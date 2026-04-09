use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn tag(args: &[String], options: &OutputOptions) -> Result<(), i32> {
    if args.len() < 2 {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "missing_args"})
            );
        } else if !options.quiet {
            eprintln!("{} Missing arguments", "✗".red());
            println!(
                "{}",
                "  Usage: stfu tag <SECRET_NAME> <tag1> [tag2...]".dimmed()
            );
        }
        return Err(EXIT_USER_ERROR);
    }

    let name = &args[0];
    let tags_to_add = &args[1..];

    let vault = get_unlocked_vault(options)?;

    // Check if secret exists
    let secrets = vault.list_secrets(None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;
    let exists = secrets.iter().any(|s| s.name == *name);
    if !exists {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "not_found", "name": name})
            );
        } else if !options.quiet {
            eprintln!("{} Secret \"{}\" not found", "✗".red(), name);
        }
        return Err(EXIT_USER_ERROR);
    }

    let tags_vec: Vec<String> = tags_to_add.to_vec();
    let success = vault.add_tags(name, &tags_vec).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;

    let new_tags = vault.get_tags(name).unwrap_or_default();

    if options.json {
        println!(
            "{}",
            serde_json::json!({"success": success, "name": name, "tags": new_tags})
        );
    } else if !options.quiet {
        println!(
            "{} Tags added to {}: {}",
            "✓".green(),
            name.bold(),
            tags_to_add.join(", ")
        );
        if !new_tags.is_empty() {
            println!("{}", format!("  All tags: {}", new_tags.join(", ")).dimmed());
        }
    }

    Ok(())
}

pub fn untag(args: &[String], options: &OutputOptions) -> Result<(), i32> {
    if args.len() < 2 {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "missing_args"})
            );
        } else if !options.quiet {
            eprintln!("{} Missing arguments", "✗".red());
            println!(
                "{}",
                "  Usage: stfu untag <SECRET_NAME> <tag1> [tag2...]".dimmed()
            );
        }
        return Err(EXIT_USER_ERROR);
    }

    let name = &args[0];
    let tags_to_remove = &args[1..];

    let vault = get_unlocked_vault(options)?;

    // Check if secret exists
    let secrets = vault.list_secrets(None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;
    let exists = secrets.iter().any(|s| s.name == *name);
    if !exists {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "not_found", "name": name})
            );
        } else if !options.quiet {
            eprintln!("{} Secret \"{}\" not found", "✗".red(), name);
        }
        return Err(EXIT_USER_ERROR);
    }

    let tags_vec: Vec<String> = tags_to_remove.to_vec();
    let success = vault.remove_tags(name, &tags_vec).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_USER_ERROR
    })?;

    let new_tags = vault.get_tags(name).unwrap_or_default();

    if options.json {
        println!(
            "{}",
            serde_json::json!({"success": success, "name": name, "tags": new_tags})
        );
    } else if !options.quiet {
        println!(
            "{} Tags removed from {}: {}",
            "✓".green(),
            name.bold(),
            tags_to_remove.join(", ")
        );
        if !new_tags.is_empty() {
            println!(
                "{}",
                format!("  Remaining tags: {}", new_tags.join(", ")).dimmed()
            );
        }
    }

    Ok(())
}
