// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty passphrase`, `chatty recovery-code` and `chatty recover`: what
//! opens your key, and how to get back in on another computer.

use std::io::Write;
use std::sync::Arc;

use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

use crate::crypto::{DeviceKey, Identity};
use crate::hardening::harden_process;
use crate::keystore::KeyStore;
use crate::vault::RecoveryCode;

use super::*;

/// What a change of the key file cannot reach.
const OLDER_COPIES: &str = "Copies of identity.key made before now, such as in a backup, still open as they did: replace them.";

pub(super) fn cmd_passphrase(store: &KeyStore) -> Result<()> {
    let (before, _) = unlock_typed(store)?;
    println!("Now your new passphrase. Nobody can recover it for you.");
    let new = ask_new_passphrase(&store.username()?)?;
    store.change_passphrase(before.text.as_bytes(), new.as_bytes())?;
    println!("Your passphrase is changed. {OLDER_COPIES}");
    if store.is_tied()? {
        println!("Your recovery code stays the same.");
    }
    Ok(())
}

pub(super) fn cmd_recovery_code(store: &KeyStore) -> Result<()> {
    if !store.exists() {
        return Err(not_set_up(store));
    }
    if !interactive() {
        return fail("a recovery code is shown to you and asked back, so this needs a terminal");
    }
    if !store.can_tie() {
        return fail("no OS keyring was found, so your key can't be tied to this computer: your passphrase alone protects it");
    }
    let tied = store.is_tied()?;
    let (passphrase, _) = unlock_typed(store)?;
    if tied {
        println!("This makes a new recovery code. The one you have stops working.\n");
    }
    match new_device(store)? {
        Some(device) => finish_tie(store, &passphrase, &device),
        None => {
            println!("Nothing was changed.");
            Ok(())
        }
    }
}

pub(super) fn cmd_recover(store: &KeyStore) -> Result<()> {
    if !store.exists() {
        return Err(not_set_up(store));
    }
    if !store.is_tied()? {
        println!("There is nothing to recover: your key is not tied to a computer, so your passphrase alone opens it.");
        println!("To tie it to this one, and get a recovery code: chatty recovery-code");
        return Ok(());
    }
    await_permission(store);
    harden_process();
    check_startup_risks()?;
    let untie = !store.can_tie();
    if untie {
        println!("No OS keyring was found here, so your key can't be tied to this computer.");
        println!("From now on your passphrase alone would protect it. So it should be a strong one.");
        if !confirm("Go on?")? {
            return fail("nothing changed");
        }
    }
    let mut page = Page::default();
    let code = page.ask("Your recovery code: ").and_then(|typed| RecoveryCode::parse(&typed).map_err(CliError::Message));
    page.erase();
    let code = code?;
    let passphrase = ask_passphrase()?;
    let recovered = store.recover(&code, passphrase.text.as_bytes(), untie);
    say_warnings(store);
    recovered?;
    println!("Your key opens on this computer again. Start chatting with: chatty");
    if !untie {
        println!("Keep the recovery code: it stays the same. If someone else may have seen it: chatty recovery-code");
    }
    Ok(())
}

/// Unlock, and keep the passphrase to seal the key with again.
fn unlock_typed(store: &KeyStore) -> Result<(Typed, Arc<Identity>)> {
    if !store.exists() {
        return Err(not_set_up(store));
    }
    await_permission(store);
    let passphrase = ask_passphrase()?;
    let identity = passphrase.open(store, |passphrase| store.unlock(passphrase));
    say_warnings(store);
    let identity = identity?;
    follow_permission(store)?;
    Ok((passphrase, identity))
}

fn finish_tie(store: &KeyStore, passphrase: &Typed, device: &DeviceKey) -> Result<()> {
    if let Err(e) = store.tie(passphrase.text.as_bytes(), device) {
        store.discard_device(device);
        return Err(e.into());
    }
    println!("Your key is tied to this computer. {OLDER_COPIES}");
    Ok(())
}

// --- for people who had Chatty before keys were tied ------------------------------------

/// In your Chatty home once you were asked whether to tie your key.
const ASKED: &str = "tie-asked";

/// Offer, once, to tie a key that the passphrase alone opens. The identity, if
/// that unlocked it and the chat can go on with it.
pub(super) fn offer_tie(store: &KeyStore) -> Result<Option<Arc<Identity>>> {
    let note = store.home.join(ASKED);
    if windowed() || !interactive() || !store.exists() || note.exists() || store.is_tied().unwrap_or(true) || !store.can_tie() {
        return Ok(None);
    }
    println!("Chatty can now tie your key to this computer. Then a stolen copy of your Chatty");
    println!("folder can't be opened elsewhere, even by someone who guesses your passphrase.");
    println!("You get a recovery code to write down, for a new computer. Chatty 0.5.0 and");
    println!("older can't open your key after this.\n");
    let answered = || crate::keystore::write_private(&note, b"Chatty asked whether to tie your key (chatty recovery-code does it).\n");
    if !confirm_default_yes("Tie your key to this computer?") {
        answered()?;
        println!("Not now. To do it later: chatty recovery-code\n");
        return Ok(None);
    }
    let (passphrase, identity) = unlock_typed(store)?;
    let done = new_device(store).and_then(|device| match device {
        Some(device) => finish_tie(store, &passphrase, &device),
        None => {
            println!("Not now. To do it later: chatty recovery-code");
            Ok(())
        }
    });
    match done {
        Err(CliError::Message(e)) => println!("Your key was not tied to this computer: {e}. To try again: chatty recovery-code"),
        other => other?,
    }
    answered()?;
    println!();
    // Without an address yet, the chat first shows the pages for it, which unlock themselves.
    Ok(store.direct()?.map(|_| identity))
}

// --- in setup ------------------------------------------------------------------------------

/// What to tie a new key to, in the setup that asks plain questions. None: the passphrase alone opens it.
pub(super) fn device_for_setup(store: &KeyStore) -> Result<Option<DeviceKey>> {
    if !store.can_tie() {
        return Ok(None); // the warning about the missing keyring says so
    }
    if !interactive() {
        println!("Your passphrase alone opens your key. To tie it to this computer too: chatty recovery-code");
        return Ok(None);
    }
    println!("\nYour key is tied to this computer, so a stolen copy of it can't be opened elsewhere.\n");
    match new_device(store) {
        Err(CliError::Message(e)) => {
            println!("Your key can't be tied to this computer: {e}. To try again later: chatty recovery-code");
            Ok(None)
        }
        Ok(None) => {
            println!("Then your passphrase alone opens your key. To tie it later: chatty recovery-code");
            Ok(None)
        }
        made => made,
    }
}

// --- showing the code ---------------------------------------------------------------------

/// A secret for this computer, once you have written down the recovery code
/// for it and typed it back. None: you would rather not.
pub(super) fn new_device(store: &KeyStore) -> Result<Option<DeviceKey>> {
    let (device, code) = store.new_device()?;
    let mut page = Page::default();
    let written = written_down(&code, &mut page);
    page.erase();
    if !matches!(written, Ok(true)) {
        store.discard_device(&device);
    }
    Ok(written?.then_some(device))
}

/// Where the code is shown and typed.
trait Desk {
    fn say(&mut self, text: &str);
    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>>;
    fn erase(&mut self);
}

/// Show the code and have it typed back, as often as it takes. False: "skip".
fn written_down(code: &RecoveryCode, desk: &mut dyn Desk) -> Result<bool> {
    loop {
        desk.say("Your recovery code. Write it down on paper, and keep it away from this computer:\n");
        desk.say(&format!("    {}\n", *code.text()));
        desk.say("Without this computer's keyring, a copy of your Chatty folder opens only with");
        desk.say("this code and your passphrase. Chatty shows the code just this once.\n");
        desk.ask("Press Enter once you have written it down. ")?;
        desk.erase();
        loop {
            let typed = desk.ask("Now type it from the paper ('show' to see it again, 'skip' to go without): ")?;
            match typed.to_lowercase().as_str() {
                "skip" => return Ok(false),
                "show" | "" => break,
                typed => match RecoveryCode::parse(typed) {
                    Ok(typed) if typed == *code => return Ok(true),
                    Ok(_) => desk.say("That is another code than the one shown."),
                    Err(e) => desk.say(&format!("{e}.")),
                },
            }
        }
        desk.erase();
    }
}

/// Lines on the terminal that are taken away again, so the code does not stay
/// there to scroll back to.
#[derive(Default)]
struct Page {
    rows: u16,
}

impl Page {
    fn note(&mut self, text: &str) {
        let width = crossterm::terminal::size().map_or(80, |(columns, _)| usize::from(columns.max(1)));
        let rows: usize = text.split('\n').map(|line| line.width().max(1).div_ceil(width)).sum();
        self.rows = self.rows.saturating_add(rows as u16);
    }
}

impl Desk for Page {
    fn say(&mut self, text: &str) {
        println!("{text}");
        self.note(text);
    }

    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        let answer = Zeroizing::new(super::ask(prompt)?);
        self.note(&Zeroizing::new(format!("{prompt}{}", *answer)));
        Ok(answer)
    }

    fn erase(&mut self) {
        use crossterm::{cursor, terminal};
        let rows = std::mem::take(&mut self.rows);
        if rows > 0 && interactive() {
            let mut out = std::io::stdout();
            let up = cursor::MoveToPreviousLine(rows);
            let _ = crossterm::execute!(out, up, terminal::Clear(terminal::ClearType::FromCursorDown));
            let _ = out.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Someone who gives these answers, and sees what is said.
    struct Someone<'a> {
        answers: Vec<&'a str>,
        screen: String,
        saw: String,
    }

    impl Desk for Someone<'_> {
        fn say(&mut self, text: &str) {
            self.screen.push_str(text);
            self.saw.push_str(text);
        }
        fn ask(&mut self, _: &str) -> Result<Zeroizing<String>> {
            match self.answers.is_empty() {
                true => fail("stopped: no answer"),
                false => Ok(Zeroizing::new(self.answers.remove(0).to_owned())),
            }
        }
        fn erase(&mut self) {
            self.screen.clear();
        }
    }

    fn answer(code: &RecoveryCode, answers: &[&str]) -> (Result<bool>, String, String) {
        let mut someone = Someone { answers: answers.to_vec(), screen: String::new(), saw: String::new() };
        let result = written_down(code, &mut someone);
        (result, someone.screen, someone.saw)
    }

    #[test]
    fn the_code_counts_only_once_it_was_typed_back() {
        let code = RecoveryCode::generate();
        let text = code.text();
        let other = RecoveryCode::generate().text();
        let (result, screen, saw) = answer(&code, &["", "nonsense", &other, &text]);
        assert!(matches!(result, Ok(true)));
        assert_eq!(saw.matches(text.as_str()).count(), 1);
        assert!(!screen.contains(text.as_str()), "it is taken off the screen before it is asked back");
        assert!(saw.contains("another code"));
        let (result, _, saw) = answer(&code, &["", "show", "", &text.to_lowercase()]);
        assert!(matches!(result, Ok(true)));
        assert_eq!(saw.matches(text.as_str()).count(), 2);
        assert!(matches!(answer(&code, &["", "skip"]).0, Ok(false)));
        assert!(answer(&code, &["", "nonsense"]).0.is_err(), "the input ended");
    }
}
