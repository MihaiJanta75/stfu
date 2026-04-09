use colored::Colorize;

use crate::utils::exit_codes::{EXIT_ERROR, EXIT_USER_ERROR};
use crate::utils::output::OutputOptions;
use crate::vault::Vault;

pub fn init(args: &[String], options: &OutputOptions) -> Result<(), i32> {
    // Handle deprecated --local flag
    let has_local_flag = args.contains(&"--local".to_string()) || args.contains(&"-l".to_string());
    if has_local_flag && !options.quiet && !options.json {
        println!(
            "{} {}",
            "⚠".yellow(),
            "--local flag is deprecated (local is now the default)".dimmed()
        );
    }

    let is_global =
        options.global || args.contains(&"--global".to_string()) || args.contains(&"-g".to_string());
    let scope = if is_global { "global" } else { "local" };

    let env = options.env.as_deref().unwrap_or("default");
    let vault_path = Vault::get_vault_path(is_global, Some(env));

    // Check if already exists
    if vault_path.join("vault.db").exists() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": false,
                    "error": "already_exists",
                    "path": vault_path.to_string_lossy(),
                    "env": env,
                    "scope": scope,
                })
            );
        } else if !options.quiet {
            let scope_cap = format!(
                "{}{}",
                scope.chars().next().unwrap().to_uppercase(),
                &scope[1..]
            );
            println!(
                "{} {} vault already exists for \"{}\" at {}",
                "⚠".yellow(),
                scope_cap,
                env,
                vault_path.to_string_lossy().dimmed()
            );
            let global_flag = if is_global { " --global" } else { "" };
            println!("{}", format!("  Run: stfu{} list", global_flag).dimmed());
        }
        return Err(EXIT_USER_ERROR);
    }

    match Vault::initialize_vault(&vault_path, false) {
        Ok(()) => {
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "success": true,
                        "path": vault_path.to_string_lossy(),
                        "env": env,
                        "scope": scope,
                    })
                );
                return Ok(());
            }

            if !options.quiet {
                let scope_cap = format!(
                    "{}{}",
                    scope.chars().next().unwrap().to_uppercase(),
                    &scope[1..]
                );
                println!(
                    "{} {} vault created for \"{}\"",
                    "✓".green(),
                    scope_cap,
                    env
                );
                println!("  {}", vault_path.to_string_lossy().dimmed());
                println!();
                println!("Next steps:");
                let global_flag = if is_global { " --global" } else { "" };
                let env_flag = if env != "default" {
                    format!(" --env {}", env)
                } else {
                    String::new()
                };
                println!("  {}", format!("stfu{}{} set STRIPE_KEY", global_flag, env_flag).cyan());
                println!("  {}", format!("stfu{}{} set DATABASE_URL", global_flag, env_flag).cyan());
                println!();
            }
            Ok(())
        }
        Err(e) => {
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "success": false,
                        "error": e,
                        "env": env,
                        "scope": scope,
                    })
                );
            } else if !options.quiet {
                eprintln!("{} Failed to create vault", "✗".red());
                eprintln!("  {}", e.dimmed());
            }
            Err(EXIT_ERROR)
        }
    }
}
