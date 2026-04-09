use std::io::{self, BufRead, IsTerminal, Read};

/// Read a secret value interactively (with echo disabled) or from stdin.
pub fn read_secret_value(prompt: &str) -> io::Result<String> {
    if io::stdin().is_terminal() {
        // Interactive: use rpassword to hide input
        rpassword::prompt_password(prompt)
    } else {
        // Non-interactive: read from stdin
        read_stdin()
    }
}

/// Read all content from stdin.
pub fn read_stdin() -> io::Result<String> {
    let mut buf = String::new();
    io::stdin().lock().read_to_string(&mut buf)?;
    Ok(buf.trim_end().to_string())
}

/// Read a single line from stdin.
pub fn read_line() -> io::Result<String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end().to_string())
}
