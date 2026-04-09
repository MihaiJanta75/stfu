mod commands;
mod utils;
mod vault;

use commands::exec::ExecOptions;
use commands::export::ExportOptions;
use commands::import::ImportOptions;
use commands::run::RunOptions;
use commands::set::SetOptions;
use utils::output::OutputOptions;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = r#"
stfu - AI-native secrets manager

VAULT MANAGEMENT
  stfu init                     Create local vault (.stfu/)
  stfu init --global            Create global vault (~/.stfu/)
  stfu init --env <name>        Create vault for specific environment
  stfu list envs                List available environments

SECRET MANAGEMENT
  stfu set <NAME> [VALUE]       Set secret (prompt if no value)
  stfu set <NAME> --stdin       Set secret from stdin
  stfu set <NAME> --tag <t>     Set secret with tags (repeatable)
  stfu get <NAME>               Get secret value (human debugging)
  stfu list                     List secret names
  stfu list --tag <t>           List secrets with tag (repeatable)
  stfu rm <NAME>                Remove secret
  stfu tag <NAME> <t1> [t2...]  Add tags to secret
  stfu untag <NAME> <t1>...     Remove tags from secret
  stfu history <NAME>           Show version history for secret
  stfu rollback <NAME> --to N   Restore secret to version N

IMPORT/EXPORT
  stfu import <file>            Import secrets from .env file
  stfu import --stdin           Import secrets from stdin
  stfu import --from-env        Import from environment variables
  stfu export                   Export secrets to stdout (.env format)
  stfu export --env-file <f>    Export secrets to file

AGENT EXECUTION
  stfu run <command>              Run command with ALL secrets injected
  stfu run --tag <t> <command>    Run with secrets matching tag
  stfu <NAME> [NAME...] -- <cmd>  Inject specific secrets and run command
  stfu --tag <t> -- <cmd>         Inject secrets with tag and run command

SECRET SCANNING
  stfu scan                       Scan files for leaked secrets
  stfu scan --staged              Scan only git staged files
  stfu scan --path <dir>          Scan specific directory

OPTIONS
  --no-mask                       Disable output masking (for debugging)

GLOBAL FLAGS
  -g, --global                  Use global vault (~/.stfu/) instead of local
  --env <name>                  Use specific environment (default: "default")
  --tag <name>                  Filter by tag (repeatable for multiple tags)
  --json                        Output as JSON
  -q, --quiet                   Suppress output, use exit codes

ENVIRONMENT VARIABLES
  STFU_GLOBAL                   Alternative to --global flag (set to "1" or "true")
  STFU_ENV                      Alternative to --env flag

EXAMPLES
  stfu init                                               # Create local vault
  stfu init --global                                      # Create global vault
  stfu set STRIPE_KEY
  stfu set AWS_KEY --tag aws --tag prod                   # Set with tags
  stfu list
  stfu list --tag aws                                     # Filter by tag
  stfu run ./deploy.sh                                    # All secrets injected
  stfu --tag aws run ./deploy.sh                          # Only aws-tagged secrets
  stfu STRIPE_KEY -- curl -H "Authorization: $STRIPE_KEY" https://api.stripe.com
  stfu --env prod run ./deploy.sh                         # Use prod environment
  stfu --global list                                      # List from global vault
"#;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Parse global flags
    let json = args.contains(&"--json".to_string());
    let quiet = args.contains(&"--quiet".to_string()) || args.contains(&"-q".to_string());

    // Parse --global flag or fallback to STFU_GLOBAL
    let mut global =
        args.contains(&"--global".to_string()) || args.contains(&"-g".to_string());
    if !global {
        if let Ok(val) = std::env::var("STFU_GLOBAL") {
            global = val == "1" || val.to_lowercase() == "true";
        }
    }

    // Parse --env flag or fallback to STFU_ENV
    let mut env: Option<String> = None;
    if let Some(idx) = args.iter().position(|a| a == "--env") {
        if let Some(val) = args.get(idx + 1) {
            if !val.starts_with('-') {
                env = Some(val.clone());
            }
        }
    }
    if env.is_none() {
        if let Ok(val) = std::env::var("STFU_ENV") {
            env = Some(val);
        }
    }

    // Parse --tag flags (can appear multiple times)
    let mut tags: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--tag" {
            if let Some(val) = args.get(i + 1) {
                if !val.starts_with('-') {
                    tags.push(val.clone());
                }
            }
        }
        i += 1;
    }

    let options = OutputOptions {
        json,
        quiet,
        env: env.clone(),
        global,
        tags: if tags.is_empty() { None } else { Some(tags.clone()) },
    };

    // Remove global flags from args for command processing
    let clean_args: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            if *a == "--json" || *a == "--quiet" || *a == "-q" {
                return false;
            }
            if *a == "--global" || *a == "-g" {
                return false;
            }
            if *a == "--env" {
                return false;
            }
            if *i > 0 && args[*i - 1] == "--env" {
                return false;
            }
            if *a == "--tag" {
                return false;
            }
            if *i > 0 && args[*i - 1] == "--tag" {
                return false;
            }
            true
        })
        .map(|(_, a)| a.clone())
        .collect();

    if clean_args.is_empty()
        || clean_args[0] == "--help"
        || clean_args[0] == "-h"
    {
        if !quiet {
            print!("{}", HELP);
        }
        std::process::exit(0);
    }

    if clean_args[0] == "--version" || clean_args[0] == "-v" {
        if json {
            println!("{}", serde_json::json!({"version": VERSION}));
        } else if !quiet {
            println!("stfu {}", VERSION);
        }
        std::process::exit(0);
    }

    let command = &clean_args[0];

    // Check if this is the exec pattern: stfu SECRET [SECRET...] -- cmd
    let dash_dash_index = clean_args.iter().position(|a| a == "--");
    if let Some(dd_idx) = dash_dash_index {
        if dd_idx > 0 || options.tags.as_ref().is_some_and(|t| !t.is_empty()) {
            let no_mask = clean_args.contains(&"--no-mask".to_string());
            let secret_names: Vec<String> = clean_args[..dd_idx]
                .iter()
                .filter(|a| *a != "--no-mask")
                .cloned()
                .collect();
            let cmd_args: Vec<String> = clean_args[dd_idx + 1..].to_vec();

            if cmd_args.is_empty() {
                eprintln!("Error: No command specified after --");
                std::process::exit(1);
            }

            let exec_opts = ExecOptions {
                no_mask,
                env: env.clone(),
                global,
                tags: options.tags.clone(),
            };

            match commands::exec::exec(&secret_names, &cmd_args, &exec_opts) {
                Ok(()) => std::process::exit(0),
                Err(code) => std::process::exit(code),
            }
        }
    }

    // Standard commands
    let result = match command.as_str() {
        "init" => commands::init::init(&clean_args[1..], &options),

        "set" => {
            if clean_args.len() < 2 {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_name"})
                    );
                } else if !quiet {
                    eprintln!("Error: Secret name required");
                    eprintln!("Usage: stfu set <NAME> [VALUE]");
                }
                std::process::exit(1);
            }
            let set_stdin = clean_args.contains(&"--stdin".to_string());
            let set_value = clean_args
                .get(2)
                .filter(|v| !v.starts_with('-'))
                .cloned();
            let set_opts = SetOptions {
                stdin: set_stdin,
                value: set_value,
            };
            commands::set::set(&clean_args[1], &set_opts, &options)
        }

        "get" => {
            if clean_args.len() < 2 {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_name"})
                    );
                } else if !quiet {
                    eprintln!("Error: Secret name required");
                    eprintln!("Usage: stfu get <NAME>");
                }
                std::process::exit(1);
            }
            commands::get::get(&clean_args[1], &options)
        }

        "list" => {
            if clean_args.get(1).map(|s| s.as_str()) == Some("envs") {
                commands::list_envs::list_envs(&options)
            } else {
                commands::list::list(&options)
            }
        }

        "rm" | "remove" | "delete" => {
            if clean_args.len() < 2 {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_name"})
                    );
                } else if !quiet {
                    eprintln!("Error: Secret name required");
                    eprintln!("Usage: stfu rm <NAME>");
                }
                std::process::exit(1);
            }
            commands::rm::rm(&clean_args[1], &options)
        }

        "import" => {
            let from_stdin = clean_args.contains(&"--stdin".to_string());
            let from_env = clean_args.contains(&"--from-env".to_string());
            let pattern_index = clean_args.iter().position(|a| a == "--pattern");
            let pattern = pattern_index.and_then(|i| clean_args.get(i + 1).cloned());

            let file_args: Vec<String> = clean_args[1..]
                .iter()
                .filter(|a| {
                    !a.starts_with("--")
                        && pattern
                            .as_ref()
                            .map(|p| a.as_str() != p.as_str())
                            .unwrap_or(true)
                })
                .cloned()
                .collect();

            let import_opts = ImportOptions {
                stdin: from_stdin,
                from_env,
                pattern,
            };

            commands::import::import_secrets(&file_args, &import_opts, &options)
        }

        "export" => {
            let env_file_index = clean_args.iter().position(|a| a == "--env-file");
            let env_file = env_file_index.and_then(|i| clean_args.get(i + 1).cloned());

            let export_opts = ExportOptions { env_file };
            commands::export::export_secrets(&export_opts, &options)
        }

        "scan" => commands::scan::scan(&clean_args[1..], &options),

        "tag" => commands::tag::tag(&clean_args[1..], &options),

        "untag" => commands::tag::untag(&clean_args[1..], &options),

        "history" => {
            if clean_args.len() < 2 {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_name"})
                    );
                } else if !quiet {
                    eprintln!("Error: Secret name required");
                    eprintln!("Usage: stfu history <NAME>");
                }
                std::process::exit(1);
            }
            commands::history::history(&clean_args[1], &options)
        }

        "rollback" => {
            if clean_args.len() < 2 {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_name"})
                    );
                } else if !quiet {
                    eprintln!("Error: Secret name required");
                    eprintln!("Usage: stfu rollback <NAME> --to <version>");
                }
                std::process::exit(1);
            }
            let to_index = clean_args.iter().position(|a| a == "--to");
            let target = to_index.and_then(|i| clean_args.get(i + 1));
            match target {
                Some(v) => match v.parse::<i64>() {
                    Ok(version) => {
                        commands::rollback::rollback(&clean_args[1], version, &options)
                    }
                    Err(_) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "success": false,
                                    "error": "invalid_version",
                                })
                            );
                        } else if !quiet {
                            eprintln!("Error: --to <version> must be a number");
                        }
                        std::process::exit(1);
                    }
                },
                None => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "success": false,
                                "error": "missing_version",
                            })
                        );
                    } else if !quiet {
                        eprintln!("Error: --to <version> required");
                        eprintln!("Usage: stfu rollback <NAME> --to <version>");
                    }
                    std::process::exit(1);
                }
            }
        }

        "run" => {
            let run_no_mask = clean_args.contains(&"--no-mask".to_string());
            let run_cmd_args: Vec<String> = clean_args[1..]
                .iter()
                .filter(|a| *a != "--no-mask")
                .cloned()
                .collect();

            if run_cmd_args.is_empty() {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"success": false, "error": "missing_command"})
                    );
                } else if !quiet {
                    eprintln!("Error: Command required");
                    eprintln!("Usage: stfu run <command>");
                }
                std::process::exit(1);
            }

            let run_opts = RunOptions {
                no_mask: run_no_mask,
                env,
                global,
                tags: options.tags.clone(),
            };

            commands::run::run(&run_cmd_args, &run_opts)
        }

        _ => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "success": false,
                        "error": "unknown_command",
                        "command": command,
                    })
                );
            } else {
                eprintln!("Unknown command: {}", command);
                print!("{}", HELP);
            }
            std::process::exit(1);
        }
    };

    match result {
        Ok(()) => std::process::exit(0),
        Err(code) => std::process::exit(code),
    }
}

