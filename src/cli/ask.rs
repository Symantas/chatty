// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Asking at the terminal: questions, and passphrases that nobody sees.

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use secret_input::KeyEvent;
use zeroize::Zeroizing;

use crate::hardening::harden_process;
use crate::keystore::{KeyStore, KeyStoreError};
use crate::{window, words};

use super::*;

#[allow(deprecated)] // fixed on Windows since Rust 1.85, which this needs
pub fn user_home() -> PathBuf {
    // (found once: without HOME this asks the system's list of users, which a limited part can't)
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| std::env::home_dir().unwrap_or_else(|| PathBuf::from("."))).clone()
}

pub fn default_home() -> PathBuf {
    match std::env::var_os("CHATTY_HOME") {
        Some(home) if !home.is_empty() => PathBuf::from(home),
        _ => user_home().join(".chatty"),
    }
}

/// A person at a terminal, who can answer questions as they come.
pub(super) fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// The longest answer accepted, in bytes (an invite code is far shorter).
const MAX_ANSWER: usize = 1 << 20;

pub(super) fn read_stdin_line() -> Option<String> {
    secret_input::read_line(MAX_ANSWER).ok().flatten().map(|line| line.trim_end_matches('\r').to_owned())
}

pub(super) fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    match read_stdin_line() {
        Some(answer) => Ok(answer.trim().to_owned()),
        None => fail("stopped: no answer"),
    }
}

pub(super) fn confirm(question: &str) -> Result<bool> {
    if std::io::stdin().is_terminal() && !window::quiet() {
        return Err(CliError::Interrupted);
    }
    Ok(["y", "yes"].contains(&ask(&format!("{question} [y/N] "))?.to_lowercase().as_str()))
}

pub(super) fn confirm_default_yes(question: &str) -> bool {
    match ask(&format!("{question} [Y/n] ")) {
        Ok(answer) => ["", "y", "yes"].contains(&answer.to_lowercase().as_str()),
        Err(_) => {
            println!(); // input ended
            false
        }
    }
}

/// The longest passphrase accepted, in bytes. Its buffer is this big from the
/// start and never grows: a `String` that grows moves its text to a bigger
/// allocation and frees the old one *without* wiping it, which would leave
/// pieces of the passphrase in freed memory.
pub const MAX_SECRET_BYTES: usize = 1024;

/// Where a passphrase is typed into.
pub fn empty_secret() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES))
}

/// Add `text` to a secret without reallocating it; false (and nothing added) if it does not fit.
pub fn push_secret(secret: &mut String, text: &str) -> bool {
    debug_assert!(secret.capacity() >= MAX_SECRET_BYTES);
    if secret.len() + text.len() > MAX_SECRET_BYTES {
        return false;
    }
    secret.push_str(text);
    true
}

/// A passphrase read from `input`, one line, at most [`MAX_SECRET_BYTES`]: for scripts.
pub fn read_secret_line(input: &mut impl Read) -> Result<Zeroizing<String>> {
    secret_line(secret_input::line_from(input, MAX_SECRET_BYTES))
}

fn secret_line(line: std::io::Result<Option<Zeroizing<String>>>) -> Result<Zeroizing<String>> {
    match line {
        Ok(Some(line)) => Ok(line),
        Ok(None) => fail("stopped: no passphrase"),
        Err(e) if e.get_ref().is_some_and(|e| e.is::<secret_input::TooLong>()) => {
            fail(format!("passphrase too long: at most {MAX_SECRET_BYTES} bytes"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => fail("the passphrase is not valid UTF-8 text"),
        Err(_) => fail("stopped: no passphrase"),
    }
}

/// A passphrase as it was typed.
#[derive(Default)]
pub struct Typed {
    pub text: Zeroizing<String>,
    /// The characters in it that an older Chatty would have missed.
    pub alt_gr: Zeroizing<String>,
}

impl Typed {
    /// Remember what older versions missed: what AltGr typed, and on Windows characters that come in
    /// two halves (once each; the buffer never grows, as with [`push_secret`]).
    pub fn heard(alt_gr: &mut String, key: &KeyEvent) {
        let halves = match key.code {
            secret_input::KeyCode::Char(c) if cfg!(windows) && c.len_utf16() == 2 => Some(c),
            _ => None,
        };
        if let Some(c) = window::alt_gr(key).or(halves).filter(|c| !alt_gr.contains(*c)) {
            push_secret(alt_gr, c.encode_utf8(&mut [0; 4]));
        }
    }

    /// As older versions heard it, and so saved it, where that is something else: on Windows they
    /// missed most emoji (up to 0.7), and what AltGr types too (up to 0.3; @ on many keyboards,
    /// digits on some).
    fn before(&self) -> impl Iterator<Item = Zeroizing<String>> + '_ {
        let without = |missed: fn(char) -> bool| {
            let mut before = Zeroizing::new(String::with_capacity(self.text.len()));
            before.extend(self.text.chars().filter(|c| !(missed(*c) && self.alt_gr.contains(*c))));
            before
        };
        let emoji = without(|c| c.len_utf16() == 2);
        let all = without(|_| true);
        let other = all.len() < emoji.len();
        [(emoji.len() < self.text.len()).then_some(emoji), other.then_some(all)].into_iter().flatten()
    }

    /// Open `store` with it, by `open`. If it was saved with characters missing, it is saved in full first.
    pub(super) fn open<T>(
        &self,
        store: &KeyStore,
        open: impl Fn(&[u8]) -> std::result::Result<T, KeyStoreError>,
    ) -> std::result::Result<T, KeyStoreError> {
        let text = self.text.as_bytes();
        open(text).or_else(|wrong| {
            let resealed = self.before().any(|before| store.reseal(before.as_bytes(), text).is_ok());
            if resealed {
                open(text)
            } else {
                Err(wrong)
            }
        })
    }
}

/// Read a passphrase without showing it, at a terminal; from standard input otherwise (scripts).
pub(super) fn read_secret(prompt: &str) -> Result<Typed> {
    if !std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        let secret = secret_line(secret_input::read_line(MAX_SECRET_BYTES));
        if secret.is_ok() {
            eprintln!();
        }
        return secret.map(|text| Typed { text, ..Typed::default() });
    }
    use secret_input::{read, Event, KeyCode, KeyEventKind, KeyModifiers};
    // The terminal stops showing what you type before you are asked, not just after.
    crossterm::terminal::enable_raw_mode()?;
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut secret = empty_secret();
    let mut alt_gr = empty_secret();
    let too_long = || fail(format!("passphrase too long: at most {MAX_SECRET_BYTES} bytes"));
    let result = loop {
        let event = read();
        if let Ok(Event::Key(key)) = &event {
            Typed::heard(&mut alt_gr, key);
        }
        match event {
            Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break Err(CliError::Interrupted),
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) && secret.is_empty() => {
                    break fail("stopped: no passphrase")
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => secret.clear(),
                KeyCode::Char(c) if window::alt_gr(&key).is_some() || !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if !push_secret(&mut secret, c.encode_utf8(&mut [0; 4])) {
                        break too_long();
                    }
                }
                KeyCode::Backspace => {
                    secret.pop();
                }
                _ => {}
            },
            Ok(Event::Paste(text)) => {
                if !push_secret(&mut secret, &text) {
                    break too_long();
                }
            }
            Ok(_) => {}
            Err(e) => break Err(e.into()),
        }
    };
    let _ = crossterm::terminal::disable_raw_mode();
    eprintln!();
    result.map(|()| Typed { text: secret, alt_gr })
}

/// Code loaded into Chatty as it started (LD_PRELOAD and the like) could read
/// the passphrase as it is typed and the keys once unlocked. Say so and ask,
/// once per run, before unlocking anything.
pub(super) fn check_startup_risks() -> Result<()> {
    crate::hardening::closed_from_start().map_err(CliError::Message)?;
    ask_about_note()?;
    ask_about(crate::integrity::startup_risks(), "Unlock your keys anyway?", "stopped: your keys stay locked")
}

/// Whether to ask about `risks`: once per run.
fn to_ask_about(risks: &[String]) -> bool {
    static ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    !risks.is_empty() && !ASKED.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// What comes before any passphrase in Chatty's own window: what an earlier Chatty found, and the same risks. False: you
/// would rather not go on. (Of the note not to look for spy tools its pages only say that Chatty Guard is off.)
pub(super) fn check_startup_risks_in(window: &mut crate::ui::Window) -> Result<bool> {
    harden_process();
    let go_on = |window: &mut _, title: &str, text| {
        own::question(window, own::Asked { title: title.into(), text, no: "Close Chatty", yes: "Go on" })
    };
    if let Some(note) = attack_to_tell() {
        if !go_on(window, "Chatty stopped itself", vec![for_window(&note)])? {
            return Ok(false);
        }
        told_in_window();
    }
    crate::hardening::closed_from_start().map_err(CliError::Message)?;
    let risks = crate::integrity::startup_risks();
    if !to_ask_about(&risks) {
        return Ok(true);
    }
    let mut text = vec!["What started Chatty could read your passphrase and keys:".to_owned()];
    text.extend(risks.iter().map(|risk| for_window(risk)));
    text.push("If you did not set this up yourself, something on this computer may be spying on programs.".into());
    Ok(go_on(window, "Unlock your keys anyway?", text)?)
}

pub(super) fn ask_about(risks: Vec<String>, question: &str, stopped: &str) -> Result<()> {
    if !to_ask_about(&risks) {
        return Ok(());
    }
    eprintln!("Warning: what started Chatty could read your passphrase and keys:");
    for risk in &risks {
        eprintln!("  - {risk}");
    }
    eprintln!("If you did not set this up yourself, something on this computer may be spying on programs.");
    if confirm(question)? {
        Ok(())
    } else {
        fail(stopped)
    }
}

/// Every command that handles secrets starts here, so harden the process first.
pub(super) fn ask_passphrase() -> Result<Typed> {
    harden_process();
    tell_of_attack(false);
    check_startup_risks()?;
    read_secret("Passphrase: ")
}

/// A new passphrase for `name`, typed twice: one that is hard to guess. At a
/// terminal you are asked until it is, and can have one made; a script fails.
pub(super) fn ask_new_passphrase(name: &str) -> Result<Zeroizing<String>> {
    let person = interactive();
    if person {
        println!("Use at least four words that don't belong together, or press Enter for random ones.");
    }
    loop {
        let passphrase = ask_passphrase()?.text;
        if person && passphrase.is_empty() {
            show_random_passphrase()?;
            continue;
        }
        let wrong = match words::weakness(&passphrase, name) {
            None if *read_secret("Repeat passphrase: ")?.text == *passphrase => return Ok(passphrase),
            None => "Those two were not the same.".to_owned(),
            Some(weakness) => weakness,
        };
        if !person {
            return fail(wrong);
        }
        println!("{wrong} Try again.");
    }
}

/// Show a random passphrase to write down, on a screen of its own: what stays
/// in the terminal's history could be read there later.
fn show_random_passphrase() -> Result<()> {
    use crossterm::{cursor::MoveTo, execute, terminal};
    execute!(std::io::stdout(), terminal::EnterAlternateScreen, terminal::Clear(terminal::ClearType::All), MoveTo(0, 0))?;
    println!("Your random passphrase:\n\n    {}\n", *words::passphrase());
    let done = ask("Write it down on paper. Then press Enter, and type it.");
    execute!(std::io::stdout(), terminal::Clear(terminal::ClearType::All), terminal::LeaveAlternateScreen)?;
    done.map(|_| ())
}
