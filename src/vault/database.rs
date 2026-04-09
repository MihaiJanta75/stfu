use rusqlite::{Connection, params};

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS secrets (
    name TEXT PRIMARY KEY,
    encrypted_value BLOB NOT NULL,
    iv BLOB NOT NULL,
    tags TEXT DEFAULT '[]',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS secrets_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    encrypted_value BLOB NOT NULL,
    iv BLOB NOT NULL,
    tags TEXT DEFAULT '[]',
    archived_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, version)
);

CREATE INDEX IF NOT EXISTS idx_secrets_history_name ON secrets_history(name);
";

/// Open (or create) a SQLite database at the given path and ensure the schema exists.
pub fn open_database(path: &str) -> Result<Connection, String> {
    let conn =
        Connection::open(path).map_err(|e| format!("Failed to open database: {}", e))?;

    // Enable WAL mode for better concurrency
    conn.execute_batch("PRAGMA journal_mode=WAL;")
        .map_err(|e| format!("Failed to set journal mode: {}", e))?;

    init_schema(&conn)?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|e| format!("Failed to initialize schema: {}", e))?;

    // Migration: add tags column if it doesn't exist
    let has_tags = conn
        .prepare("PRAGMA table_info(secrets)")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get::<_, String>(1))
                .map(|rows| rows.filter_map(|r| r.ok()).any(|name| name == "tags"))
        })
        .unwrap_or(false);

    if !has_tags {
        conn.execute("ALTER TABLE secrets ADD COLUMN tags TEXT DEFAULT '[]'", [])
            .map_err(|e| format!("Failed to add tags column: {}", e))?;
    }

    Ok(())
}

// ─── Secret CRUD ───────────────────────────────────────────────────────────

pub fn upsert_secret(
    conn: &Connection,
    name: &str,
    encrypted_value: &[u8],
    iv: &[u8],
    tags_json: &str,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO secrets (name, encrypted_value, iv, tags, updated_at)
         VALUES (?1, ?2, ?3, ?4, CURRENT_TIMESTAMP)
         ON CONFLICT(name) DO UPDATE SET
           encrypted_value = excluded.encrypted_value,
           iv = excluded.iv,
           tags = excluded.tags,
           updated_at = CURRENT_TIMESTAMP",
        params![name, encrypted_value, iv, tags_json],
    )
    .map_err(|e| format!("Failed to upsert secret: {}", e))?;
    Ok(())
}

pub struct SecretRow {
    pub encrypted_value: Vec<u8>,
    pub iv: Vec<u8>,
    pub tags: String,
}

pub fn get_secret_row(conn: &Connection, name: &str) -> Result<Option<SecretRow>, String> {
    let mut stmt = conn
        .prepare("SELECT encrypted_value, iv, tags FROM secrets WHERE name = ?1")
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let result = stmt
        .query_row(params![name], |row| {
            Ok(SecretRow {
                encrypted_value: row.get(0)?,
                iv: row.get(1)?,
                tags: row.get::<_, String>(2).unwrap_or_else(|_| "[]".to_string()),
            })
        })
        .optional()
        .map_err(|e| format!("Failed to get secret: {}", e))?;

    Ok(result)
}

pub struct SecretMetaRow {
    pub name: String,
    pub tags: String,
    pub created_at: String,
    pub updated_at: String,
}

pub fn list_secrets(conn: &Connection) -> Result<Vec<SecretMetaRow>, String> {
    let mut stmt = conn
        .prepare("SELECT name, tags, created_at, updated_at FROM secrets ORDER BY name")
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map([], |row| {
            Ok(SecretMetaRow {
                name: row.get(0)?,
                tags: row.get::<_, String>(1).unwrap_or_else(|_| "[]".to_string()),
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })
        .map_err(|e| format!("Failed to list secrets: {}", e))?
        .filter_map(|r| r.ok())
        .collect();

    Ok(rows)
}

pub fn delete_secret(conn: &Connection, name: &str) -> Result<bool, String> {
    let changes = conn
        .execute("DELETE FROM secrets WHERE name = ?1", params![name])
        .map_err(|e| format!("Failed to delete secret: {}", e))?;
    Ok(changes > 0)
}

pub fn update_tags(conn: &Connection, name: &str, tags_json: &str) -> Result<bool, String> {
    let changes = conn
        .execute(
            "UPDATE secrets SET tags = ?1, updated_at = CURRENT_TIMESTAMP WHERE name = ?2",
            params![tags_json, name],
        )
        .map_err(|e| format!("Failed to update tags: {}", e))?;
    Ok(changes > 0)
}

pub fn get_tags(conn: &Connection, name: &str) -> Result<String, String> {
    let mut stmt = conn
        .prepare("SELECT tags FROM secrets WHERE name = ?1")
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let result = stmt
        .query_row(params![name], |row| {
            row.get::<_, String>(0)
                .or(Ok("[]".to_string()))
        })
        .optional()
        .map_err(|e| format!("Failed to get tags: {}", e))?;

    Ok(result.unwrap_or_else(|| "[]".to_string()))
}

// ─── History ───────────────────────────────────────────────────────────────

pub fn archive_secret(
    conn: &Connection,
    name: &str,
    encrypted_value: &[u8],
    iv: &[u8],
    tags_json: &str,
) -> Result<(), String> {
    let max_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM secrets_history WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .unwrap_or(0);

    let next_version = max_version + 1;

    conn.execute(
        "INSERT INTO secrets_history (name, version, encrypted_value, iv, tags) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, next_version, encrypted_value, iv, tags_json],
    )
    .map_err(|e| format!("Failed to archive secret: {}", e))?;

    Ok(())
}

pub struct HistoryRow {
    pub version: i64,
    pub tags: String,
    pub archived_at: String,
}

pub fn get_history(conn: &Connection, name: &str) -> Result<Vec<HistoryRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT version, tags, archived_at FROM secrets_history WHERE name = ?1 ORDER BY version DESC",
        )
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map(params![name], |row| {
            Ok(HistoryRow {
                version: row.get(0)?,
                tags: row.get::<_, String>(1).unwrap_or_else(|_| "[]".to_string()),
                archived_at: row.get(2)?,
            })
        })
        .map_err(|e| format!("Failed to get history: {}", e))?
        .filter_map(|r| r.ok())
        .collect();

    Ok(rows)
}

pub fn get_history_version(
    conn: &Connection,
    name: &str,
    version: i64,
) -> Result<Option<SecretRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT encrypted_value, iv, tags FROM secrets_history WHERE name = ?1 AND version = ?2",
        )
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let result = stmt
        .query_row(params![name, version], |row| {
            Ok(SecretRow {
                encrypted_value: row.get(0)?,
                iv: row.get(1)?,
                tags: row.get::<_, String>(2).unwrap_or_else(|_| "[]".to_string()),
            })
        })
        .optional()
        .map_err(|e| format!("Failed to get history version: {}", e))?;

    Ok(result)
}

pub fn clear_history(conn: &Connection, name: &str) -> Result<(), String> {
    conn.execute(
        "DELETE FROM secrets_history WHERE name = ?1",
        params![name],
    )
    .map_err(|e| format!("Failed to clear history: {}", e))?;
    Ok(())
}

pub fn prune_history(conn: &Connection, name: &str, keep: i64) -> Result<(), String> {
    conn.execute(
        "DELETE FROM secrets_history WHERE name = ?1 AND id NOT IN (
            SELECT id FROM secrets_history WHERE name = ?2 ORDER BY version DESC LIMIT ?3
        )",
        params![name, name, keep],
    )
    .map_err(|e| format!("Failed to prune history: {}", e))?;
    Ok(())
}

/// Extension trait to provide `.optional()` on rusqlite results.
trait OptionalExt<T> {
    fn optional(self) -> Result<Option<T>, rusqlite::Error>;
}

impl<T> OptionalExt<T> for Result<T, rusqlite::Error> {
    fn optional(self) -> Result<Option<T>, rusqlite::Error> {
        match self {
            Ok(val) => Ok(Some(val)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
