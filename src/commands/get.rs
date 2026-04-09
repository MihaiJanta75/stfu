use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn get(name: &str, options: &OutputOptions) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;
    let value = vault.get_secret(name).map_err(|e| {
        if !options.quiet {
            eprintln!("{} {}", "✗".red(), e);
        }
        EXIT_USER_ERROR
    })?;

    match value {
        Some(v) => {
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({"success": true, "name": name, "value": v})
                );
            } else {
                println!("{}", v);
            }
            Ok(())
        }
        None => {
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({"success": false, "error": "not_found", "name": name})
                );
            } else if !options.quiet {
                eprintln!("{} Secret {} not found", "✗".red(), name.bold());
            }
            Err(EXIT_USER_ERROR)
        }
    }
}
