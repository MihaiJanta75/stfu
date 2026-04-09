use colored::Colorize;

use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub fn list(options: &OutputOptions) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;
    let secrets = vault
        .list_secrets(options.tags.as_deref())
        .map_err(|e| {
            eprintln!("{} {}", "✗".red(), e);
            1
        })?;

    // JSON output
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "filter": options.tags,
                "secrets": secrets.iter().map(|s| serde_json::json!({
                    "name": s.name,
                    "tags": s.tags,
                    "created_at": s.created_at,
                    "updated_at": s.updated_at,
                })).collect::<Vec<_>>(),
            }))
            .unwrap()
        );
        return Ok(());
    }

    // Quiet output — just names
    if options.quiet {
        for secret in &secrets {
            println!("{}", secret.name);
        }
        return Ok(());
    }

    // Human output
    let filter_msg = options
        .tags
        .as_ref()
        .filter(|t| !t.is_empty())
        .map(|t| format!(" (filtered by: {})", t.join(", ")))
        .unwrap_or_default();

    if secrets.is_empty() {
        println!();
        println!("{}", format!("No secrets found{}.", filter_msg).dimmed());
        println!();
        println!("Add a secret with {}", "stfu set <NAME>".cyan());
        println!();
        return Ok(());
    }

    println!();
    println!("{}", format!("Secrets{}", filter_msg).bold());
    println!();
    for secret in &secrets {
        let tag_str = if secret.tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", secret.tags.join(", ")).dimmed().to_string()
        };
        println!("{} {}{}", "●".green(), secret.name, tag_str);
    }
    println!();
    println!("{}", format!("{} secret(s)", secrets.len()).dimmed());
    println!();

    Ok(())
}
