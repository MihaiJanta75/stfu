use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::input::read_secret_value;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub struct SetOptions {
    pub stdin: bool,
    pub value: Option<String>,
}

pub fn set(name: &str, set_opts: &SetOptions, options: &OutputOptions) -> Result<(), i32> {
    // Validate secret name
    let re = regex_lite::Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    if !re.is_match(name) {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "invalid_name", "name": name})
            );
        } else if !options.quiet {
            eprintln!("{} Invalid name format", "✗".red());
            println!(
                "{}",
                "  Must be uppercase with underscores (e.g., STRIPE_KEY)".dimmed()
            );
        }
        return Err(EXIT_USER_ERROR);
    }

    let value = if let Some(ref v) = set_opts.value {
        v.clone()
    } else if set_opts.stdin {
        crate::utils::input::read_stdin()
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    } else {
        let prompt = format!("Enter value for {}: ", name.bold());
        read_secret_value(&prompt).unwrap_or_default()
    };

    if value.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": "empty_value", "name": name})
            );
        } else if !options.quiet {
            eprintln!("{} Empty value not allowed", "✗".red());
        }
        return Err(EXIT_USER_ERROR);
    }

    let vault = get_unlocked_vault(options)?;
    vault
        .set_secret(name, &value, options.tags.clone())
        .map_err(|e| {
            if !options.quiet {
                eprintln!("{} {}", "✗".red(), e);
            }
            EXIT_USER_ERROR
        })?;

    if options.json {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "name": name,
                "tags": options.tags.as_deref().unwrap_or(&[]),
            })
        );
    } else if !options.quiet {
        let tag_msg = options
            .tags
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| format!(" with tags: {}", t.join(", ")))
            .unwrap_or_default();
        println!("{} Secret {} saved{}", "✓".green(), name.bold(), tag_msg);
    }

    Ok(())
}
