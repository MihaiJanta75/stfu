use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use colored::Colorize;

use crate::utils::exit_codes::{EXIT_AUTH_FAILED, EXIT_NO_VAULT, EXIT_USER_ERROR};
use crate::vault::Vault;
use crate::commands::exec::{expand_env_vars, mask_secrets};

pub struct RunOptions {
    pub no_mask: bool,
    pub env: Option<String>,
    pub global: bool,
    pub tags: Option<Vec<String>>,
}

/// Run a command with ALL secrets injected as environment variables.
pub fn run(cmd_args: &[String], options: &RunOptions) -> Result<(), i32> {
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

    // Get secrets (optionally filtered by tags)
    let secret_metas = vault
        .list_secrets(options.tags.as_deref())
        .map_err(|e| {
            eprintln!("{} {}", "✗".red(), e);
            EXIT_USER_ERROR
        })?;

    let mut secrets = HashMap::new();
    for meta in &secret_metas {
        if let Ok(Some(value)) = vault.get_secret(&meta.name) {
            secrets.insert(meta.name.clone(), value);
        }
    }

    if secrets.is_empty() {
        let tag_msg = options
            .tags
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| format!(" with tags: {}", t.join(", ")))
            .unwrap_or_default();
        eprintln!("{} No secrets in vault{}", "⚠".yellow(), tag_msg);
        println!("{}", "  Add secrets with: stfu set <NAME>".dimmed());
    }

    // Build environment with all secrets
    let mut env: HashMap<String, String> = std::env::vars().collect();
    for (k, v) in &secrets {
        env.insert(k.clone(), v.clone());
    }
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
        if let Some(stdout) = child.stdout.take() {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                if let Ok(line) = line {
                    println!("{}", mask_secrets(&line, &secret_values));
                }
            }
        }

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
