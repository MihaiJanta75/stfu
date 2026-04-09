use std::fs;

use colored::Colorize;

use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub struct ExportOptions {
    pub env_file: Option<String>,
}

pub fn export_secrets(export_opts: &ExportOptions, options: &OutputOptions) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;
    let secrets = vault.list_secrets(None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        1
    })?;

    if secrets.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": true, "exported": 0})
            );
        } else if !options.quiet {
            println!("{}", "No secrets to export".dimmed());
        }
        return Ok(());
    }

    let mut lines = Vec::new();
    for secret in &secrets {
        if let Ok(Some(value)) = vault.get_secret(&secret.name) {
            let escaped = escape_env_value(&value);
            lines.push(format!("{}={}", secret.name, escaped));
        }
    }

    let content = format!("{}\n", lines.join("\n"));

    if let Some(ref env_file) = export_opts.env_file {
        fs::write(env_file, &content).map_err(|e| {
            eprintln!("{} Failed to write file: {}", "✗".red(), e);
            1
        })?;

        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "exported": secrets.len(),
                    "file": env_file,
                })
            );
        } else if !options.quiet {
            println!(
                "{} Exported {} secret(s) to {}",
                "✓".green(),
                format!("{}", secrets.len()).bold(),
                env_file.dimmed()
            );
        }
    } else {
        // Write to stdout
        print!("{}", content);

        if options.json {
            eprintln!(
                "{}",
                serde_json::json!({"success": true, "exported": secrets.len()})
            );
        }
    }

    Ok(())
}

/// Escape a value for .env file format.
pub fn escape_env_value(value: &str) -> String {
    if value.contains(' ')
        || value.contains('"')
        || value.contains('\'')
        || value.contains('\n')
        || value.contains('$')
        || value.contains('`')
        || value.contains('\\')
    {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('$', "\\$")
            .replace('`', "\\`");
        format!("\"{}\"", escaped)
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_simple() {
        assert_eq!(escape_env_value("hello"), "hello");
    }

    #[test]
    fn test_escape_with_spaces() {
        assert_eq!(escape_env_value("hello world"), "\"hello world\"");
    }

    #[test]
    fn test_escape_with_quotes() {
        assert_eq!(escape_env_value("say \"hi\""), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn test_escape_with_newline() {
        assert_eq!(escape_env_value("line1\nline2"), "\"line1\\nline2\"");
    }

    #[test]
    fn test_escape_with_dollar() {
        assert_eq!(escape_env_value("$HOME"), "\"\\$HOME\"");
    }
}
