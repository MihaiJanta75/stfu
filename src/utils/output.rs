use colored::Colorize;
use serde::Serialize;

/// Options that control output formatting across all commands.
#[derive(Debug, Clone, Default)]
pub struct OutputOptions {
    pub json: bool,
    pub quiet: bool,
    pub env: Option<String>,
    pub global: bool,
    pub tags: Option<Vec<String>>,
}

// Styled output helpers (matching psst's chalk-based helpers)

pub fn success(msg: &str) {
    println!("{} {}", "✓".green(), msg);
}

pub fn info(msg: &str) {
    println!("{} {}", "ℹ".blue(), msg);
}

pub fn warn(msg: &str) {
    println!("{} {}", "⚠".yellow(), msg);
}

pub fn error(msg: &str) {
    eprintln!("{} {}", "✗".red(), msg);
}

pub fn bullet(msg: &str) {
    println!("{} {}", "●".green(), msg);
}

pub fn bullet_dim(msg: &str) {
    println!("{} {}", "●".dimmed(), msg);
}

pub fn hint(msg: &str) {
    println!("  {}", msg.dimmed());
}

pub fn header(title: &str) {
    println!();
    println!("{}", title.bold());
    println!();
}

pub fn json_output<T: Serialize>(data: &T) {
    if let Ok(s) = serde_json::to_string_pretty(data) {
        println!("{}", s);
    }
}
