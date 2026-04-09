use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn rm(name: &str, options: &OutputOptions) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;
    let removed = vault.remove_secret(name).map_err(|e| {
        if !options.quiet {
            eprintln!("{} {}", "✗".red(), e);
        }
        EXIT_USER_ERROR
    })?;

    if removed {
        let _ = vault.clear_history(name);
    }

    if !removed {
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

    if options.json {
        println!("{}", serde_json::json!({"success": true, "name": name}));
    } else if !options.quiet {
        println!("{} Secret {} removed", "✓".green(), name.bold());
    }

    Ok(())
}
