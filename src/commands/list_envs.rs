use colored::Colorize;

use crate::utils::output::OutputOptions;
use crate::vault::Vault;

pub fn list_envs(options: &OutputOptions) -> Result<(), i32> {
    let global_envs = Vault::list_environments(true);
    let local_envs = Vault::list_environments(false);

    if options.json {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "global": global_envs,
                "local": local_envs,
            })
        );
        return Ok(());
    }

    if options.quiet {
        let mut all_envs: Vec<String> = global_envs
            .into_iter()
            .chain(local_envs)
            .collect();
        all_envs.sort();
        all_envs.dedup();
        for env in &all_envs {
            println!("{}", env);
        }
        return Ok(());
    }

    // Human output
    if global_envs.is_empty() && local_envs.is_empty() {
        println!();
        println!("{}", "No environments found.".dimmed());
        println!();
        println!(
            "Create one with {} (local) or {} (global)",
            "stfu init".cyan(),
            "stfu init --global".cyan()
        );
        println!();
        return Ok(());
    }

    if !global_envs.is_empty() {
        println!();
        println!("{}", "Global Environments".bold());
        println!();
        for env in &global_envs {
            println!("{} {}", "●".green(), env);
        }
    }

    if !local_envs.is_empty() {
        println!();
        println!("{}", "Local Environments".bold());
        println!();
        for env in &local_envs {
            println!("{} {}", "●".green(), env);
        }
    }

    println!();
    Ok(())
}
