use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use colored::Colorize;

use crate::utils::exit_codes::{EXIT_AUTH_FAILED, EXIT_NO_VAULT, EXIT_USER_ERROR};
use crate::vault::Vault;

pub struct ExecOptions {
    pub no_mask: bool,
    pub env: Option<String>,
    pub global: bool,
    pub tags: Option<Vec<String>>,
}

/// Expand $VAR and ${VAR} references in a string using the given env.
pub fn expand_env_vars(arg: &str, env: &HashMap<String, String>) -> String {
    let re = regex_lite::Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    re.replace_all(arg, |caps: &regex_lite::Captures| {
        let name = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        if let Some(val) = env.get(name) {
            val.clone()
        } else {
            caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
        }
    })
    .to_string()
}

/// Replace secret values in text with [REDACTED].
pub fn mask_secrets(text: &str, secrets: &[String]) -> String {
    let mut masked = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            masked = masked.replace(secret, "[REDACTED]");
        }
    }
    masked
}

pub fn exec(
    secret_names: &[String],
    cmd_args: &[String],
    options: &ExecOptions,
) -> Result<(), i32> {
    let vault_path =
        Vault::find_vault_path(options.global, options.env.as_deref());

    let vault_path = match vault_path {
        Some(p) => p,
        None => {
            let scope = if options.global { "global" } else { "local" };
            let env_msg = options
                .env
                .as_ref()
                .map(|e| format!(" for environment \"{}\"", e))
                .unwrap_or_default();
            eprintln!("{} No {} vault found{}", "✗".red(), scope, env_msg);
            let global_flag = if options.global { " --global" } else { "" };
            let env_flag = options
                .env
                .as_ref()
                .map(|e| format!(" --env {}", e))
                .unwrap_or_default();
            println!(
                "{}",
                format!("  Run: stfu init{}{}", global_flag, env_flag).dimmed()
            );
            return Err(EXIT_NO_VAULT);
        }
    };

    let mut vault = Vault::open(&vault_path, None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_AUTH_FAILED
    })?;

    if !vault.unlock() {
        eprintln!("{} Failed to unlock vault", "✗".red());
        println!(
            "{}",
            "  Ensure keychain is available or set STFU_PASSWORD".dimmed()
        );
        return Err(EXIT_AUTH_FAILED);
    }

    // Get secrets — either by name or by tag
    let mut secrets = HashMap::new();

    if options.tags.as_ref().is_some_and(|t| !t.is_empty()) && secret_names.is_empty() {
        // Tag-based selection
        let tags = options.tags.as_ref().unwrap();
        let secret_metas = vault.list_secrets(Some(tags)).map_err(|e| {
            eprintln!("{} {}", "✗".red(), e);
            EXIT_USER_ERROR
        })?;

        for meta in &secret_metas {
            if let Ok(Some(value)) = vault.get_secret(&meta.name) {
                secrets.insert(meta.name.clone(), value);
            }
        }

        if secrets.is_empty() {
            eprintln!(
                "{} No secrets with tags: {}",
                "⚠".yellow(),
                tags.join(", ")
            );
            println!("{}", "  Add tags with: stfu tag <NAME> <tag>".dimmed());
        }
    } else {
        // Name-based selection
        let named_secrets = vault.get_secrets(secret_names).map_err(|e| {
            eprintln!("{} {}", "✗".red(), e);
            EXIT_USER_ERROR
        })?;

        let mut missing = Vec::new();
        for name in secret_names {
            if let Some(val) = named_secrets.get(name) {
                secrets.insert(name.clone(), val.clone());
            } else if let Ok(val) = std::env::var(name) {
                secrets.insert(name.clone(), val);
            } else {
                missing.push(name.clone());
            }
        }

        if !missing.is_empty() {
            eprintln!(
                "{} Missing secrets: {}",
                "✗".red(),
                missing.join(", ").bold()
            );
            println!("{}", "  Add with: stfu set <NAME>".dimmed());
            return Err(EXIT_USER_ERROR);
        }
    }

    // Build environment with secrets
    let mut env: HashMap<String, String> = std::env::vars().collect();
    for (k, v) in &secrets {
        env.insert(k.clone(), v.clone());
    }
    // Remove STFU_PASSWORD from child env for safety
    env.remove("STFU_PASSWORD");

    let cmd = &cmd_args[0];
    let args = &cmd_args[1..];
    let should_mask = !options.no_mask;

    let secret_values: Vec<String> = if should_mask {
        secrets.values().filter(|v| !v.is_empty()).cloned().collect()
    } else {
        vec![]
    };

    // Expand $VAR and ${VAR} in args
    let expanded_args: Vec<String> = args.iter().map(|a| expand_env_vars(a, &env)).collect();

    let stdio_mode = if should_mask {
        Stdio::piped()
    } else {
        Stdio::inherit()
    };

    let mut child = Command::new(cmd)
        .args(&expanded_args)
        .envs(&env)
        .stdin(Stdio::inherit())
        .stdout(stdio_mode)
        .stderr(if should_mask {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .spawn()
        .map_err(|e| {
            eprintln!("{} Failed to execute: {}", "✗".red(), e);
            EXIT_USER_ERROR
        })?;

    if should_mask {
        // Stream and mask stdout
        if let Some(stdout) = child.stdout.take() {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                if let Ok(line) = line {
                    println!("{}", mask_secrets(&line, &secret_values));
                }
            }
        }

        // Stream and mask stderr
        if let Some(stderr) = child.stderr.take() {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                if let Ok(line) = line {
                    eprintln!("{}", mask_secrets(&line, &secret_values));
                }
            }
        }
    }

    let status = child.wait().map_err(|e| {
        eprintln!("{} Failed to wait for command: {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;

    let code = status.code().unwrap_or(1);
    if code != 0 {
        return Err(code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expand_env_vars_dollar() {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/Users/test".to_string());
        assert_eq!(expand_env_vars("$HOME/path", &env), "/Users/test/path");
    }

    #[test]
    fn test_expand_env_vars_braces() {
        let mut env = HashMap::new();
        env.insert("KEY".to_string(), "value".to_string());
        assert_eq!(expand_env_vars("${KEY}", &env), "value");
    }

    #[test]
    fn test_expand_env_vars_unknown() {
        let env = HashMap::new();
        assert_eq!(expand_env_vars("$UNKNOWN", &env), "$UNKNOWN");
    }

    #[test]
    fn test_expand_env_vars_multiple() {
        let mut env = HashMap::new();
        env.insert("A".to_string(), "1".to_string());
        env.insert("B".to_string(), "2".to_string());
        assert_eq!(expand_env_vars("$A-$B", &env), "1-2");
    }

    #[test]
    fn test_mask_secrets() {
        let text = "The key is sk-live-123 and token is tok-456";
        let secrets = vec!["sk-live-123".to_string(), "tok-456".to_string()];
        let masked = mask_secrets(text, &secrets);
        assert_eq!(masked, "The key is [REDACTED] and token is [REDACTED]");
    }

    #[test]
    fn test_mask_secrets_no_match() {
        let text = "no secrets here";
        let secrets = vec!["abc".to_string()];
        assert_eq!(mask_secrets(text, &secrets), "no secrets here");
    }

    #[test]
    fn test_mask_secrets_empty() {
        let text = "some text";
        let secrets: Vec<String> = vec![];
        assert_eq!(mask_secrets(text, &secrets), "some text");
    }

    #[test]
    fn test_mask_secrets_repeated() {
        let text = "key=abc&verify=abc";
        let secrets = vec!["abc".to_string()];
        assert_eq!(
            mask_secrets(text, &secrets),
            "key=[REDACTED]&verify=[REDACTED]"
        );
    }
}
