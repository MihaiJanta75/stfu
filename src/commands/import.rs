use std::fs;
use std::path::Path;

use colored::Colorize;

use crate::utils::exit_codes::EXIT_USER_ERROR;
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

pub struct ImportOptions {
    pub stdin: bool,
    pub from_env: bool,
    pub pattern: Option<String>,
}

pub fn import_secrets(
    file_args: &[String],
    import_opts: &ImportOptions,
    options: &OutputOptions,
) -> Result<(), i32> {
    let vault = get_unlocked_vault(options)?;

    let entries: Vec<(String, String)> = if import_opts.from_env {
        import_from_env(import_opts.pattern.as_deref())
    } else if import_opts.stdin {
        let content = crate::utils::input::read_stdin().unwrap_or_default();
        parse_env_content(&content)
    } else {
        let file_path = match file_args.first() {
            Some(f) => f,
            None => {
                if options.json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_file"})
                    );
                } else if !options.quiet {
                    eprintln!("{} File path required", "✗".red());
                    println!("{}", "  Usage: stfu import <file>".dimmed());
                }
                return Err(EXIT_USER_ERROR);
            }
        };

        if !Path::new(file_path).exists() {
            if options.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "success": false,
                        "error": "file_not_found",
                        "file": file_path
                    })
                );
            } else if !options.quiet {
                eprintln!("{} File not found: {}", "✗".red(), file_path);
            }
            return Err(EXIT_USER_ERROR);
        }

        let content = fs::read_to_string(file_path).map_err(|e| {
            if !options.quiet {
                eprintln!("{} Failed to read file: {}", "✗".red(), e);
            }
            EXIT_USER_ERROR
        })?;
        parse_env_content(&content)
    };

    if entries.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": true, "imported": 0, "skipped": 0})
            );
        } else if !options.quiet {
            println!("{}", "No secrets to import".dimmed());
        }
        return Ok(());
    }

    let re = regex_lite::Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    let mut imported = 0;
    let mut skipped = 0;

    for (name, value) in &entries {
        if !re.is_match(name) {
            skipped += 1;
            continue;
        }
        if let Err(e) = vault.set_secret(name, value, None) {
            if !options.quiet {
                eprintln!("{} Failed to set {}: {}", "✗".red(), name, e);
            }
            skipped += 1;
            continue;
        }
        imported += 1;
    }

    if options.json {
        println!(
            "{}",
            serde_json::json!({"success": true, "imported": imported, "skipped": skipped})
        );
        return Ok(());
    }

    if !options.quiet {
        println!(
            "{} Imported {} secret(s)",
            "✓".green(),
            format!("{}", imported).bold()
        );
        if skipped > 0 {
            println!("{}", format!("  Skipped {} invalid entries", skipped).dimmed());
        }
    }

    Ok(())
}

/// Parse .env file content into name=value pairs.
pub fn parse_env_content(content: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let eq_index = match trimmed.find('=') {
            Some(i) => i,
            None => continue,
        };

        let name = trimmed[..eq_index].trim().to_string();
        let mut value = trimmed[eq_index + 1..].trim().to_string();

        // Strip surrounding quotes
        if (value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\''))
        {
            value = value[1..value.len() - 1].to_string();
        }

        if !name.is_empty() && !value.is_empty() {
            entries.push((name, value));
        }
    }

    entries
}

/// Import secrets from environment variables.
pub fn import_from_env(pattern: Option<&str>) -> Vec<(String, String)> {
    let re = regex_lite::Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    let pattern_re = pattern.and_then(|p| regex_lite::Regex::new(p).ok());

    let mut entries = Vec::new();

    for (name, value) in std::env::vars() {
        if value.is_empty() {
            continue;
        }

        if let Some(ref pre) = pattern_re {
            if !pre.is_match(&name) {
                continue;
            }
        }

        if re.is_match(&name) {
            entries.push((name, value));
        }
    }

    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_env_content_basic() {
        let content = "KEY1=value1\nKEY2=value2\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], ("KEY1".to_string(), "value1".to_string()));
        assert_eq!(entries[1], ("KEY2".to_string(), "value2".to_string()));
    }

    #[test]
    fn test_parse_env_content_with_comments() {
        let content = "# comment\nKEY=value\n# another comment\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], ("KEY".to_string(), "value".to_string()));
    }

    #[test]
    fn test_parse_env_content_with_quotes() {
        let content = "KEY1=\"quoted value\"\nKEY2='single quoted'\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            ("KEY1".to_string(), "quoted value".to_string())
        );
        assert_eq!(
            entries[1],
            ("KEY2".to_string(), "single quoted".to_string())
        );
    }

    #[test]
    fn test_parse_env_content_empty_lines() {
        let content = "\n\nKEY=value\n\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn test_parse_env_content_no_value() {
        let content = "KEY=\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 0);
    }

    #[test]
    fn test_parse_env_content_equals_in_value() {
        let content = "DATABASE_URL=postgres://user:pass@host/db?opt=val\n";
        let entries = parse_env_content(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].1,
            "postgres://user:pass@host/db?opt=val"
        );
    }
}
