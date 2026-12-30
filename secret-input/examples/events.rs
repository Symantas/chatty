//! Shows what comes from your terminal, until Ctrl-C: `cargo run -p secret-input --example events`
//!
//! It prints each key, so don't type a secret here.

use std::io;

use secret_input::{read, Event, KeyCode, KeyEvent, KeyModifiers};

fn main() -> io::Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    let result = show();
    crossterm::terminal::disable_raw_mode()?;
    result
}

fn show() -> io::Result<()> {
    loop {
        let event = read()?;
        print!("{event:?}\r\n");
        if event == Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)) {
            return Ok(());
        }
    }
}
