use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn rollback(name: &str, target_version: i64, options: &OutputOptions) -> Result<(), i32> {
    if target_version < 1 {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": false,
                    "error": "invalid_version",
                    "message": "--to must be a positive integer",
                })
            );
        } else if !options.quiet {
            eprintln!("{} --to must be a positive integer", "✗".red());
        }
        return Err(EXIT_USER_ERROR);
    }

    let vault = get_unlocked_vault(options)?;
    let success = vault.rollback(name, target_version).map_err(|e| {
        if !options.quiet {
            eprintln!("{} {}", "✗".red(), e);
        }
        EXIT_USER_ERROR
    })?;

    if !success {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": false,
                    "error": "rollback_failed",
                    "name": name,
                    "version": target_version,
                })
            );
        } else if !options.quiet {
            eprintln!(
                "{} Cannot rollback {} to v{} (secret or version not found)",
                "✗".red(),
                name.bold(),
                target_version
            );
        }
        return Err(EXIT_USER_ERROR);
    }

    if options.json {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "name": name,
                "restored_version": target_version,
            })
        );
    } else if !options.quiet {
        println!(
            "{} Rolled back {} to v{}",
            "✓".green(),
            name.bold(),
            target_version
        );
    }

    Ok(())
}
