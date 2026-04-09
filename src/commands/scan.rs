use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use colored::Colorize;

use crate::utils::exit_codes::{EXIT_ERROR, EXIT_USER_ERROR};
use crate::utils::output::OutputOptions;
use crate::commands::common::get_unlocked_vault;

struct ScanMatch {
    file: String,
    line: usize,
    secret_name: String,
}

const MIN_SECRET_LENGTH: usize = 4;

pub fn scan(args: &[String], options: &OutputOptions) -> Result<(), i32> {
    let staged = args.contains(&"--staged".to_string());
    let path_index = args.iter().position(|a| a == "--path");
    let scan_path = path_index.and_then(|i| args.get(i + 1).cloned());

    // Get vault and secrets
    let vault = get_unlocked_vault(options)?;
    let secret_metas = vault.list_secrets(None).map_err(|e| {
        eprintln!("{} {}", "✗".red(), e);
        EXIT_ERROR
    })?;

    if secret_metas.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "matches": [],
                    "filesScanned": 0,
                    "secretsChecked": 0,
                })
            );
        } else if !options.quiet {
            println!("{} No secrets in vault to scan for", "⚠".yellow());
        }
        return Ok(());
    }

    // Get all secret values
    let mut secrets = std::collections::HashMap::new();
    for meta in &secret_metas {
        if let Ok(Some(value)) = vault.get_secret(&meta.name) {
            if value.len() >= MIN_SECRET_LENGTH {
                secrets.insert(meta.name.clone(), value);
            }
        }
    }

    if secrets.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "matches": [],
                    "filesScanned": 0,
                    "secretsChecked": 0,
                })
            );
        } else if !options.quiet {
            println!(
                "{} No secrets long enough to scan for (min 4 chars)",
                "⚠".yellow()
            );
        }
        return Ok(());
    }

    // Get files to scan
    let files = get_files_to_scan(staged, scan_path.as_deref()).map_err(|e| {
        if options.json {
            println!(
                "{}",
                serde_json::json!({"success": false, "error": e})
            );
        } else if !options.quiet {
            eprintln!("{} {}", "✗".red(), e);
        }
        EXIT_ERROR
    })?;

    if files.is_empty() {
        if options.json {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "matches": [],
                    "filesScanned": 0,
                    "secretsChecked": secrets.len(),
                })
            );
        } else if !options.quiet {
            println!("{} No files to scan", "✓".green());
        }
        return Ok(());
    }

    // Scan files
    let (matches, files_scanned) = scan_files(&files, &secrets);

    // Output results
    if options.json {
        let match_json: Vec<serde_json::Value> = matches
            .iter()
            .map(|m| {
                serde_json::json!({
                    "file": m.file,
                    "line": m.line,
                    "secretName": m.secret_name,
                })
            })
            .collect();

        println!(
            "{}",
            serde_json::json!({
                "success": matches.is_empty(),
                "matches": match_json,
                "filesScanned": files_scanned,
                "secretsChecked": secrets.len(),
            })
        );
        if !matches.is_empty() {
            return Err(EXIT_USER_ERROR);
        }
        return Ok(());
    }

    if options.quiet {
        if !matches.is_empty() {
            return Err(EXIT_USER_ERROR);
        }
        return Ok(());
    }

    // Human output
    if matches.is_empty() {
        println!(
            "{} Scanned {} files - no secrets found",
            "✓".green(),
            files_scanned
        );
        return Ok(());
    }

    println!();
    println!("{} {}", "✗".red(), "Secrets found in files:".bold());
    println!();

    // Group by file
    let mut by_file: std::collections::HashMap<String, Vec<&ScanMatch>> =
        std::collections::HashMap::new();
    for m in &matches {
        by_file.entry(m.file.clone()).or_default().push(m);
    }

    for (file, file_matches) in &by_file {
        for m in file_matches {
            println!("  {}:{}", file.cyan(), format!("{}", m.line).yellow());
            println!("    {}", format!("Contains: {}", m.secret_name).dimmed());
        }
        println!();
    }

    let unique_secrets: std::collections::HashSet<&str> =
        matches.iter().map(|m| m.secret_name.as_str()).collect();
    println!(
        "{}",
        format!(
            "Found {} secret(s) in {} file(s)",
            unique_secrets.len(),
            by_file.len()
        )
        .dimmed()
    );

    Err(EXIT_USER_ERROR)
}

fn get_files_to_scan(staged: bool, scan_path: Option<&str>) -> Result<Vec<String>, String> {
    if staged {
        let output = ProcessCommand::new("git")
            .args(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
            .output()
            .map_err(|_| "Not a git repository or git not available".to_string())?;

        if !output.status.success() {
            return Err("Not a git repository or git not available".to_string());
        }

        Ok(String::from_utf8_lossy(&output.stdout)
            .trim()
            .lines()
            .filter(|l| !l.is_empty())
            .map(|s| s.to_string())
            .collect())
    } else if let Some(path) = scan_path {
        if !Path::new(path).exists() {
            return Err(format!("Path not found: {}", path));
        }
        Ok(get_files_recursive(Path::new(path)))
    } else {
        // Default: all tracked files
        let output = ProcessCommand::new("git")
            .args(["ls-files"])
            .output();

        match output {
            Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout)
                .trim()
                .lines()
                .filter(|l| !l.is_empty())
                .map(|s| s.to_string())
                .collect()),
            _ => Ok(get_files_recursive(Path::new("."))),
        }
    }
}

fn get_files_recursive(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();

    fn walk(dir: &Path, files: &mut Vec<String>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if !should_skip_dir(&path) {
                        walk(&path, files);
                    }
                } else if !should_skip_file(&path) {
                    if let Some(s) = path.to_str() {
                        files.push(s.to_string());
                    }
                }
            }
        }
    }

    walk(dir, &mut files);
    files
}

fn should_skip_dir(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    matches!(
        name,
        "node_modules" | ".git" | ".stfu" | ".psst" | "dist" | "build" | "target"
    )
}

fn should_skip_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

    matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "ico" | "woff" | "woff2" | "ttf" | "eot" | "pdf"
            | "zip" | "tar" | "gz" | "db" | "sqlite" | "lock"
    ) || matches!(
        name,
        "package-lock.json" | "yarn.lock" | "bun.lockb" | "Cargo.lock"
    )
}

fn scan_files(
    files: &[String],
    secrets: &std::collections::HashMap<String, String>,
) -> (Vec<ScanMatch>, usize) {
    let mut matches = Vec::new();
    let mut files_scanned = 0;

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    for file in files {
        let path = Path::new(file);
        if !path.exists() || !path.is_file() {
            continue;
        }

        // Skip large files (> 1MB)
        if let Ok(meta) = path.metadata() {
            if meta.len() > 1_048_576 {
                continue;
            }
        }

        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        // Skip binary files
        if content.contains('\0') {
            continue;
        }

        files_scanned += 1;

        let lines: Vec<&str> = content.lines().collect();
        for (secret_name, secret_value) in secrets {
            for (i, line) in lines.iter().enumerate() {
                if line.contains(secret_value.as_str()) {
                    let rel_path = path
                        .strip_prefix(&cwd)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .to_string();
                    matches.push(ScanMatch {
                        file: rel_path,
                        line: i + 1,
                        secret_name: secret_name.clone(),
                    });
                }
            }
        }
    }

    (matches, files_scanned)
}
