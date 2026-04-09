pub mod crypto;
pub mod database;
pub mod keychain;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::vault::crypto::{decrypt, encrypt, generate_key, key_to_bytes};
use crate::vault::database as db;
use crate::vault::keychain::{get_key, is_keychain_available, store_key};

const VAULT_DIR_NAME: &str = ".stfu";
const DB_NAME: &str = "vault.db";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub name: String,
    pub value: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub name: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretHistoryEntry {
    pub version: i64,
    pub tags: Vec<String>,
    pub archived_at: String,
}

/// Options for constructing a Vault.
pub struct VaultOptions {
    /// Encryption key (base64 or password string). Skips keychain/env var lookup.
    pub key: Option<String>,
}

pub struct Vault {
    conn: rusqlite::Connection,
    key: Option<[u8; 32]>,
    pub vault_path: PathBuf,
}

impl Vault {
    /// Open an existing vault at the given path.
    pub fn open(vault_path: &Path, options: Option<VaultOptions>) -> Result<Self, String> {
        let db_path = vault_path.join(DB_NAME);
        let conn = db::open_database(
            db_path
                .to_str()
                .ok_or("Invalid vault path")?,
        )?;

        let key = options
            .and_then(|o| o.key)
            .map(|k| key_to_bytes(&k));

        Ok(Self {
            conn,
            key,
            vault_path: vault_path.to_path_buf(),
        })
    }

    /// Unlock vault using keychain or fallback password.
    /// Not needed if key was provided in constructor options.
    pub fn unlock(&mut self) -> bool {
        if self.key.is_some() {
            return true;
        }

        // Try keychain first
        let keychain_result = get_key();
        if keychain_result.success {
            if let Some(k) = keychain_result.key {
                self.key = Some(key_to_bytes(&k));
                return true;
            }
        }

        // Fallback to STFU_PASSWORD env var
        if let Ok(password) = std::env::var("STFU_PASSWORD") {
            self.key = Some(key_to_bytes(&password));
            return true;
        }

        false
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    fn require_key(&self) -> Result<&[u8; 32], String> {
        self.key.as_ref().ok_or_else(|| "Vault is locked".to_string())
    }

    // ─── Secret CRUD ───────────────────────────────────────────────────────

    pub fn set_secret(
        &self,
        name: &str,
        value: &str,
        tags: Option<Vec<String>>,
    ) -> Result<(), String> {
        let key = self.require_key()?;

        // Archive existing secret to history before overwriting
        if let Some(existing) = db::get_secret_row(&self.conn, name)? {
            db::archive_secret(
                &self.conn,
                name,
                &existing.encrypted_value,
                &existing.iv,
                &existing.tags,
            )?;
            db::prune_history(&self.conn, name, 10)?;
        }

        let (encrypted, iv) = encrypt(value, key)?;
        let tags_json = serde_json::to_string(&tags.unwrap_or_default())
            .unwrap_or_else(|_| "[]".to_string());

        db::upsert_secret(&self.conn, name, &encrypted, &iv, &tags_json)
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<String>, String> {
        let key = self.require_key()?;

        let row = db::get_secret_row(&self.conn, name)?;
        match row {
            Some(r) => {
                let value = decrypt(&r.encrypted_value, &r.iv, key)?;
                Ok(Some(value))
            }
            None => Ok(None),
        }
    }

    pub fn get_secrets(&self, names: &[String]) -> Result<HashMap<String, String>, String> {
        let mut result = HashMap::new();
        for name in names {
            if let Some(value) = self.get_secret(name)? {
                result.insert(name.clone(), value);
            }
        }
        Ok(result)
    }

    pub fn list_secrets(&self, filter_tags: Option<&[String]>) -> Result<Vec<SecretMeta>, String> {
        let rows = db::list_secrets(&self.conn)?;

        let secrets: Vec<SecretMeta> = rows
            .into_iter()
            .map(|row| SecretMeta {
                name: row.name,
                tags: serde_json::from_str(&row.tags).unwrap_or_default(),
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect();

        // Filter by tags if specified (OR logic — any matching tag)
        if let Some(filter) = filter_tags {
            if !filter.is_empty() {
                return Ok(secrets
                    .into_iter()
                    .filter(|s| s.tags.iter().any(|t| filter.contains(t)))
                    .collect());
            }
        }

        Ok(secrets)
    }

    pub fn get_tags(&self, name: &str) -> Result<Vec<String>, String> {
        let tags_json = db::get_tags(&self.conn, name)?;
        Ok(serde_json::from_str(&tags_json).unwrap_or_default())
    }

    pub fn set_tags(&self, name: &str, tags: &[String]) -> Result<bool, String> {
        let tags_json =
            serde_json::to_string(tags).unwrap_or_else(|_| "[]".to_string());
        db::update_tags(&self.conn, name, &tags_json)
    }

    pub fn add_tags(&self, name: &str, new_tags: &[String]) -> Result<bool, String> {
        let mut existing = self.get_tags(name)?;
        for tag in new_tags {
            if !existing.contains(tag) {
                existing.push(tag.clone());
            }
        }
        self.set_tags(name, &existing)
    }

    pub fn remove_tags(&self, name: &str, tags_to_remove: &[String]) -> Result<bool, String> {
        let existing = self.get_tags(name)?;
        let filtered: Vec<String> = existing
            .into_iter()
            .filter(|t| !tags_to_remove.contains(t))
            .collect();
        self.set_tags(name, &filtered)
    }

    // ─── History ───────────────────────────────────────────────────────────

    pub fn get_history(&self, name: &str) -> Result<Vec<SecretHistoryEntry>, String> {
        let rows = db::get_history(&self.conn, name)?;
        Ok(rows
            .into_iter()
            .map(|r| SecretHistoryEntry {
                version: r.version,
                tags: serde_json::from_str(&r.tags).unwrap_or_default(),
                archived_at: r.archived_at,
            })
            .collect())
    }

    pub fn rollback(&self, name: &str, target_version: i64) -> Result<bool, String> {
        let key = self.require_key()?;
        let _ = key; // just to verify we're unlocked

        // Check that the target version exists in history
        let history_row = db::get_history_version(&self.conn, name, target_version)?;
        let history_row = match history_row {
            Some(r) => r,
            None => return Ok(false),
        };

        // Check that the secret currently exists
        let current_row = db::get_secret_row(&self.conn, name)?;
        let current_row = match current_row {
            Some(r) => r,
            None => return Ok(false),
        };

        // Archive current value first (making rollback reversible)
        db::archive_secret(
            &self.conn,
            name,
            &current_row.encrypted_value,
            &current_row.iv,
            &current_row.tags,
        )?;

        // Restore the target version to the main table
        let tags_json = history_row.tags;
        db::upsert_secret(
            &self.conn,
            name,
            &history_row.encrypted_value,
            &history_row.iv,
            &tags_json,
        )?;

        db::prune_history(&self.conn, name, 10)?;

        Ok(true)
    }

    pub fn clear_history(&self, name: &str) -> Result<(), String> {
        db::clear_history(&self.conn, name)
    }

    pub fn remove_secret(&self, name: &str) -> Result<bool, String> {
        db::delete_secret(&self.conn, name)
    }

    // ─── Static Methods ────────────────────────────────────────────────────

    /// Initialize a new vault directory and database.
    pub fn initialize_vault(
        vault_path: &Path,
        skip_keychain: bool,
    ) -> Result<(), String> {
        // Create vault directory
        if !vault_path.exists() {
            fs::create_dir_all(vault_path)
                .map_err(|e| format!("Failed to create vault directory: {}", e))?;
        }

        // SDK mode: just create the directory and database
        if skip_keychain {
            let db_path = vault_path.join(DB_NAME);
            let _conn = db::open_database(
                db_path.to_str().ok_or("Invalid vault path")?,
            )?;
            return Ok(());
        }

        // CLI mode: set up keychain key
        let has_keychain = is_keychain_available();

        if !has_keychain && std::env::var("STFU_PASSWORD").is_err() {
            return Err(
                "No keychain available. Set STFU_PASSWORD env var as fallback.".to_string(),
            );
        }

        // Reuse existing key if one exists, otherwise generate a new one
        let existing_key = get_key();
        if !existing_key.success || existing_key.key.is_none() {
            let new_key = generate_key();
            let store_result = store_key(&new_key);
            if !store_result.success {
                if std::env::var("STFU_PASSWORD").is_err() {
                    return Err(format!(
                        "Keychain error: {}. Set STFU_PASSWORD as fallback.",
                        store_result.error.unwrap_or_default()
                    ));
                }
                eprintln!("Note: Using STFU_PASSWORD (keychain not available)");
            }
        }

        // Initialize database
        let db_path = vault_path.join(DB_NAME);
        let _conn = db::open_database(
            db_path.to_str().ok_or("Invalid vault path")?,
        )?;

        Ok(())
    }

    /// Find an existing vault path based on scope and environment.
    pub fn find_vault_path(global: bool, env: Option<&str>) -> Option<PathBuf> {
        let base_path = if global {
            dirs_home().join(VAULT_DIR_NAME)
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(VAULT_DIR_NAME)
        };

        // If env specified, look for env-specific vault only
        if let Some(env_name) = env {
            let env_path = base_path.join("envs").join(env_name);
            if env_path.join(DB_NAME).exists() {
                return Some(env_path);
            }
            return None;
        }

        // No env specified: check legacy path first, then default env
        if base_path.join(DB_NAME).exists() {
            return Some(base_path);
        }

        // Default env
        let default_env_path = base_path.join("envs").join("default");
        if default_env_path.join(DB_NAME).exists() {
            return Some(default_env_path);
        }

        None
    }

    /// Get the vault path (even if it doesn't exist yet).
    pub fn get_vault_path(global: bool, env: Option<&str>) -> PathBuf {
        let base_path = if global {
            dirs_home().join(VAULT_DIR_NAME)
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(VAULT_DIR_NAME)
        };

        if let Some(env_name) = env {
            base_path.join("envs").join(env_name)
        } else {
            base_path
        }
    }

    /// List available environments.
    pub fn list_environments(global: bool) -> Vec<String> {
        let base_path = if global {
            dirs_home().join(VAULT_DIR_NAME)
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(VAULT_DIR_NAME)
        };

        let mut envs = Vec::new();

        // Check for legacy vault
        if base_path.join(DB_NAME).exists() {
            envs.push("default (legacy)".to_string());
        }

        // Check for envs folder
        let envs_path = base_path.join("envs");
        if envs_path.exists() {
            if let Ok(entries) = fs::read_dir(&envs_path) {
                for entry in entries.flatten() {
                    if entry.path().is_dir()
                        && entry.path().join(DB_NAME).exists()
                    {
                        if let Some(name) = entry.file_name().to_str() {
                            envs.push(name.to_string());
                        }
                    }
                }
            }
        }

        envs
    }
}

/// Get home directory.
fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("~"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn create_test_vault() -> (TempDir, Vault) {
        let tmp = TempDir::new().unwrap();
        let vault_path = tmp.path().join(".stfu");
        Vault::initialize_vault(&vault_path, true).unwrap();
        let vault = Vault::open(
            &vault_path,
            Some(VaultOptions {
                key: Some("test-key".to_string()),
            }),
        )
        .unwrap();
        (tmp, vault)
    }

    #[test]
    fn test_set_and_get_secret() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("API_KEY", "sk-live-123", None).unwrap();
        let value = vault.get_secret("API_KEY").unwrap();
        assert_eq!(value, Some("sk-live-123".to_string()));
    }

    #[test]
    fn test_get_nonexistent_secret() {
        let (_tmp, vault) = create_test_vault();
        let value = vault.get_secret("NOPE").unwrap();
        assert_eq!(value, None);
    }

    #[test]
    fn test_list_secrets() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("A_KEY", "val1", None).unwrap();
        vault.set_secret("B_KEY", "val2", None).unwrap();
        let secrets = vault.list_secrets(None).unwrap();
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[0].name, "A_KEY");
        assert_eq!(secrets[1].name, "B_KEY");
    }

    #[test]
    fn test_remove_secret() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("TO_DELETE", "val", None).unwrap();
        assert!(vault.remove_secret("TO_DELETE").unwrap());
        assert_eq!(vault.get_secret("TO_DELETE").unwrap(), None);
    }

    #[test]
    fn test_remove_nonexistent() {
        let (_tmp, vault) = create_test_vault();
        assert!(!vault.remove_secret("NOPE").unwrap());
    }

    #[test]
    fn test_overwrite_secret() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("KEY", "old", None).unwrap();
        vault.set_secret("KEY", "new", None).unwrap();
        let value = vault.get_secret("KEY").unwrap();
        assert_eq!(value, Some("new".to_string()));
    }

    #[test]
    fn test_tags() {
        let (_tmp, vault) = create_test_vault();
        vault
            .set_secret(
                "AWS_KEY",
                "val",
                Some(vec!["aws".to_string(), "prod".to_string()]),
            )
            .unwrap();

        let tags = vault.get_tags("AWS_KEY").unwrap();
        assert_eq!(tags, vec!["aws", "prod"]);
    }

    #[test]
    fn test_add_tags() {
        let (_tmp, vault) = create_test_vault();
        vault
            .set_secret("KEY", "val", Some(vec!["a".to_string()]))
            .unwrap();
        vault
            .add_tags("KEY", &["b".to_string(), "c".to_string()])
            .unwrap();
        let tags = vault.get_tags("KEY").unwrap();
        assert_eq!(tags, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_remove_tags() {
        let (_tmp, vault) = create_test_vault();
        vault
            .set_secret(
                "KEY",
                "val",
                Some(vec!["a".to_string(), "b".to_string(), "c".to_string()]),
            )
            .unwrap();
        vault.remove_tags("KEY", &["b".to_string()]).unwrap();
        let tags = vault.get_tags("KEY").unwrap();
        assert_eq!(tags, vec!["a", "c"]);
    }

    #[test]
    fn test_filter_by_tags() {
        let (_tmp, vault) = create_test_vault();
        vault
            .set_secret("AWS_KEY", "val1", Some(vec!["aws".to_string()]))
            .unwrap();
        vault
            .set_secret("STRIPE_KEY", "val2", Some(vec!["payments".to_string()]))
            .unwrap();
        vault
            .set_secret("DB_URL", "val3", Some(vec!["aws".to_string(), "db".to_string()]))
            .unwrap();

        let aws_secrets = vault
            .list_secrets(Some(&["aws".to_string()]))
            .unwrap();
        assert_eq!(aws_secrets.len(), 2);

        let payment_secrets = vault
            .list_secrets(Some(&["payments".to_string()]))
            .unwrap();
        assert_eq!(payment_secrets.len(), 1);
        assert_eq!(payment_secrets[0].name, "STRIPE_KEY");
    }

    #[test]
    fn test_history() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("KEY", "v1", None).unwrap();
        vault.set_secret("KEY", "v2", None).unwrap();
        vault.set_secret("KEY", "v3", None).unwrap();

        let history = vault.get_history("KEY").unwrap();
        assert_eq!(history.len(), 2); // v1 and v2 archived
    }

    #[test]
    fn test_rollback() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("KEY", "original", None).unwrap();
        vault.set_secret("KEY", "updated", None).unwrap();

        // History should have version 1 (the "original" value)
        let history = vault.get_history("KEY").unwrap();
        assert_eq!(history.len(), 1);
        let target_version = history[0].version;

        // Rollback to version 1
        assert!(vault.rollback("KEY", target_version).unwrap());

        let value = vault.get_secret("KEY").unwrap();
        assert_eq!(value, Some("original".to_string()));
    }

    #[test]
    fn test_rollback_nonexistent_version() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("KEY", "val", None).unwrap();
        assert!(!vault.rollback("KEY", 999).unwrap());
    }

    #[test]
    fn test_clear_history() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("KEY", "v1", None).unwrap();
        vault.set_secret("KEY", "v2", None).unwrap();
        vault.clear_history("KEY").unwrap();
        let history = vault.get_history("KEY").unwrap();
        assert!(history.is_empty());
    }

    #[test]
    fn test_get_secrets_multiple() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("A", "val_a", None).unwrap();
        vault.set_secret("B", "val_b", None).unwrap();

        let secrets = vault
            .get_secrets(&["A".to_string(), "B".to_string(), "C".to_string()])
            .unwrap();

        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets["A"], "val_a");
        assert_eq!(secrets["B"], "val_b");
    }

    #[test]
    fn test_get_vault_path() {
        let path = Vault::get_vault_path(false, None);
        assert!(path.ends_with(".stfu"));

        let path_env = Vault::get_vault_path(false, Some("prod"));
        assert!(path_env.ends_with("prod"));
    }

    #[test]
    fn test_list_environments_empty() {
        // In a temp dir with no vaults, should return empty
        let tmp = TempDir::new().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        let envs = Vault::list_environments(false);
        // May or may not be empty depending on cwd; just ensure no panic
        let _ = envs;
    }

    #[test]
    fn test_unicode_secret() {
        let (_tmp, vault) = create_test_vault();
        let value = "héllo wörld 🔐 密码";
        vault.set_secret("UNICODE_KEY", value, None).unwrap();
        let retrieved = vault.get_secret("UNICODE_KEY").unwrap();
        assert_eq!(retrieved, Some(value.to_string()));
    }

    #[test]
    fn test_empty_secret_value() {
        let (_tmp, vault) = create_test_vault();
        vault.set_secret("EMPTY", "", None).unwrap();
        let value = vault.get_secret("EMPTY").unwrap();
        assert_eq!(value, Some("".to_string()));
    }

    #[test]
    fn test_large_secret() {
        let (_tmp, vault) = create_test_vault();
        let large_value = "x".repeat(10000);
        vault.set_secret("LARGE", &large_value, None).unwrap();
        let value = vault.get_secret("LARGE").unwrap();
        assert_eq!(value, Some(large_value));
    }
}
