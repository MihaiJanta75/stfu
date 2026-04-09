use std::process::Command;

const SERVICE_NAME: &str = "stfu";
const ACCOUNT_NAME: &str = "vault-key";

pub struct KeychainResult {
    pub success: bool,
    pub key: Option<String>,
    pub error: Option<String>,
}

/// Store encryption key in OS keychain.
pub fn store_key(key: &str) -> KeychainResult {
    match std::env::consts::OS {
        "macos" => {
            let result = Command::new("security")
                .args([
                    "add-generic-password",
                    "-s",
                    SERVICE_NAME,
                    "-a",
                    ACCOUNT_NAME,
                    "-w",
                    key,
                    "-U",
                ])
                .output();

            match result {
                Ok(output) if output.status.success() => KeychainResult {
                    success: true,
                    key: None,
                    error: None,
                },
                Ok(output) => KeychainResult {
                    success: false,
                    key: None,
                    error: Some(
                        String::from_utf8_lossy(&output.stderr)
                            .trim()
                            .to_string(),
                    ),
                },
                Err(e) => KeychainResult {
                    success: false,
                    key: None,
                    error: Some(e.to_string()),
                },
            }
        }
        "linux" => {
            // Linux: Use secret-tool (libsecret) — needs stdin pipe for the key
            let result = Command::new("secret-tool")
                .args([
                    "store",
                    "--label=stfu vault key",
                    "service",
                    SERVICE_NAME,
                    "account",
                    ACCOUNT_NAME,
                ])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write;
                    if let Some(ref mut stdin) = child.stdin {
                        stdin.write_all(key.as_bytes())?;
                    }
                    child.wait()
                });

            match result {
                Ok(status) if status.success() => KeychainResult {
                    success: true,
                    key: None,
                    error: None,
                },
                _ => KeychainResult {
                    success: false,
                    key: None,
                    error: Some("secret-tool failed".to_string()),
                },
            }
        }
        "windows" => {
            let result = Command::new("cmdkey")
                .args([
                    &format!("/generic:{}", SERVICE_NAME),
                    &format!("/user:{}", ACCOUNT_NAME),
                    &format!("/pass:{}", key),
                ])
                .output();

            match result {
                Ok(output) if output.status.success() => KeychainResult {
                    success: true,
                    key: None,
                    error: None,
                },
                Ok(output) => KeychainResult {
                    success: false,
                    key: None,
                    error: Some(
                        String::from_utf8_lossy(&output.stderr)
                            .trim()
                            .to_string(),
                    ),
                },
                Err(e) => KeychainResult {
                    success: false,
                    key: None,
                    error: Some(e.to_string()),
                },
            }
        }
        os => KeychainResult {
            success: false,
            key: None,
            error: Some(format!("Unsupported platform: {}", os)),
        },
    }
}

/// Retrieve encryption key from OS keychain.
pub fn get_key() -> KeychainResult {
    match std::env::consts::OS {
        "macos" => {
            let result = Command::new("security")
                .args([
                    "find-generic-password",
                    "-s",
                    SERVICE_NAME,
                    "-a",
                    ACCOUNT_NAME,
                    "-w",
                ])
                .output();

            match result {
                Ok(output) if output.status.success() => {
                    let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if key.is_empty() {
                        KeychainResult {
                            success: false,
                            key: None,
                            error: Some("Key not found in keychain".to_string()),
                        }
                    } else {
                        KeychainResult {
                            success: true,
                            key: Some(key),
                            error: None,
                        }
                    }
                }
                _ => KeychainResult {
                    success: false,
                    key: None,
                    error: Some("Key not found in keychain".to_string()),
                },
            }
        }
        "linux" => {
            let result = Command::new("secret-tool")
                .args(["lookup", "service", SERVICE_NAME, "account", ACCOUNT_NAME])
                .output();

            match result {
                Ok(output) if output.status.success() => {
                    let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if key.is_empty() {
                        KeychainResult {
                            success: false,
                            key: None,
                            error: Some("Key not found".to_string()),
                        }
                    } else {
                        KeychainResult {
                            success: true,
                            key: Some(key),
                            error: None,
                        }
                    }
                }
                _ => KeychainResult {
                    success: false,
                    key: None,
                    error: Some("Key not found".to_string()),
                },
            }
        }
        "windows" => {
            let result = Command::new("powershell")
                .args([
                    "-Command",
                    &format!(
                        "(Get-StoredCredential -Target '{}').Password",
                        SERVICE_NAME
                    ),
                ])
                .output();

            match result {
                Ok(output) if output.status.success() => {
                    let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if key.is_empty() {
                        KeychainResult {
                            success: false,
                            key: None,
                            error: Some("Key not found".to_string()),
                        }
                    } else {
                        KeychainResult {
                            success: true,
                            key: Some(key),
                            error: None,
                        }
                    }
                }
                _ => KeychainResult {
                    success: false,
                    key: None,
                    error: Some("Key not found".to_string()),
                },
            }
        }
        os => KeychainResult {
            success: false,
            key: None,
            error: Some(format!("Unsupported platform: {}", os)),
        },
    }
}

/// Check if keychain is available on this system.
pub fn is_keychain_available() -> bool {
    match std::env::consts::OS {
        "macos" => Command::new("which")
            .arg("security")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false),
        "linux" => Command::new("which")
            .arg("secret-tool")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false),
        "windows" => true, // cmdkey is built into Windows
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_keychain_available_returns_bool() {
        // Just ensure it doesn't panic
        let _available = is_keychain_available();
    }
}
