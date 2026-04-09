use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn history(name: &str, options: &OutputOptions) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;

    // Check secret exists
    let secrets = vault.list_secrets(None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;
    let exists = secrets.iter().any(|s| s.name == name);

    if !exists {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "not_found", "name": name})
            );
        } else if !options.quiet {
            eprintln!("{} Secret {} not found", "✗".red(), name.bold());
        }
        return Err(EXIT_USER_ERROR);
    }

    let entries = vault.get_history(name).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;

    if options.json {
        let history_json: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "version": e.version,
                    "tags": e.tags,
                    "archived_at": e.archived_at,
                })
            })
            .collect();

        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "name": name,
                "current": true,
                "history": history_json,
            })
        );
        return Ok(());
    }

    if options.quiet {
        return Ok(());
    }

    println!();
    println!("{}", format!("History for {}", name).bold());
    println!();
    println!("{} current {}", "●".green(), "(active)".dimmed());

    for entry in &entries {
        println!(
            "{} v{} {}",
            "●".dimmed(),
            entry.version,
            entry.archived_at.dimmed()
        );
    }

    println!();
    if !entries.is_empty() {
        println!(
            "{}",
            format!("{} previous version(s)", entries.len()).dimmed()
        );
        println!(
            "{}",
            format!("  Rollback: stfu rollback {} --to <version>", name).dimmed()
        );
    } else {
        println!("{}", "No previous versions".dimmed());
    }

    Ok(())
}
