use colored::Colorize;

use crate::utils::exit_codes::{EXIT_AUTH_FAILED, EXIT_NO_VAULT};
use crate::utils::output::OutputOptions;
use crate::vault::Vault;

/// Open and unlock a vault, handling errors with appropriate output.
pub fn get_unlocked_vault(options: &OutputOptions) -> Result<Vault, i32> {
    let vault_path = Vault::find_vault_path(options.global, options.env.as_deref());

    let vault_path = match vault_path {
        Some(p) => p,
        None => {
            let scope = if options.global { "global" } else { "local" };
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "success": false,
                        "error": "no_vault",
                        "scope": scope,
                        "env": options.env.as_deref().unwrap_or("default"),
                    })
                );
            } else if !options.quiet {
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
            }
            return Err(EXIT_NO_VAULT);
        }
    };

    let mut vault = Vault::open(&vault_path, None).map_err(|e| {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "open_failed", "message": e})
            );
        } else if !options.quiet {
            eprintln!("{} Failed to open vault: {}", "✗".red(), e);
        }
        EXIT_AUTH_FAILED
    })?;

    if !vault.unlock() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "unlock_failed"})
            );
        } else if !options.quiet {
            eprintln!("{} Failed to unlock vault", "✗".red());
            println!(
                "{}",
                "  Ensure keychain is available or set STFU_PASSWORD".dimmed()
            );
        }
        return Err(EXIT_AUTH_FAILED);
    }

    Ok(vault)
}
