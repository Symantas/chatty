//! Asks for a passphrase without showing it: `cargo run -p secret-input --example passphrase`

use std::io::{self, IsTerminal, Write};

use secret_input::{Event, KeyCode, KeyEventKind, KeyModifiers, Zeroizing};

/// No longer than this, in bytes.
const MOST: usize = 1024;

/// Turns raw mode off again, whatever happens. While it is on, the terminal does not show what is typed.
struct Raw;

impl Raw {
    fn on() -> io::Result<Raw> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(Raw)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
        eprintln!();
    }
}

/// None: Ctrl-C.
fn passphrase(prompt: &str) -> io::Result<Option<Zeroizing<String>>> {
    if !io::stdin().is_terminal() {
        return secret_input::read_line(MOST);
    }
    let _raw = Raw::on()?; // (before the question, so that nothing typed early is shown)
    eprint!("{prompt}");
    io::stderr().flush()?;
    // All its room from the start: a String that grows moves, and leaves its old text behind.
    let mut secret = Zeroizing::new(String::with_capacity(MOST));
    let add = |secret: &mut String, text: &str| {
        if secret.len() + text.len() > MOST {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the passphrase is too long"));
        }
        secret.push_str(text);
        Ok(())
    };
    loop {
        match secret_input::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                // (AltGr is Control and Alt on Windows, and types characters)
                let control = key.modifiers.contains(KeyModifiers::CONTROL) && !key.modifiers.contains(KeyModifiers::ALT);
                match key.code {
                    KeyCode::Enter => return Ok(Some(secret)),
                    KeyCode::Char('c') if control => return Ok(None),
                    KeyCode::Char(c) if !control => add(&mut secret, c.encode_utf8(&mut [0; 4]))?,
                    KeyCode::Backspace => {
                        secret.pop();
                    }
                    _ => {}
                }
            }
            Event::Paste(text) => add(&mut secret, &text)?,
            _ => {}
        }
    }
}

fn main() -> io::Result<()> {
    match passphrase("Passphrase: ")? {
        Some(secret) => println!("{} characters", secret.chars().count()),
        None => println!("stopped"),
    }
    Ok(())
}
