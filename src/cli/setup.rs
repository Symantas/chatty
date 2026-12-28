// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty setup`: the first run, as full-screen pages or as plain questions.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::crypto::{DeviceKey, Identity};
use crate::hardening::harden_process;
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Relay};
use crate::protocol::{self, valid_username};
use crate::vault::RecoveryCode;
use crate::welcome::{self, Allowed, End, Me, Trouble};
use crate::{install, tor_bundle, words};

use super::*;

pub(super) fn cmd_setup(store: &Arc<KeyStore>) -> Result<()> {
    if store.exists() {
        return fail(format!("you are already set up in {}. Start chatting with: chatty", store.home.display()));
    }
    store.can_create()?; // before you are asked anything
    let taken = meet_others(store)?;
    if pages_fit() {
        return match first_run(store, None, taken)? {
            Some(identity) => cmd_chat(&ChatArgs::default(), store, Some(identity)),
            None => Ok(()),
        };
    }
    println!("Welcome to Chatty! Two questions and you are ready.\n");
    println!("1/2  Your username: friends see it, so it need not be your real name.");
    let username = ask_username(&taken)?;
    println!("\n2/2  Your passphrase: it locks your keys on this computer, and Chatty asks for it");
    println!("     each time you start. Nobody can recover it for you.");
    let passphrase = ask_new_passphrase(&username)?;
    let device = device_for_setup(store)?;
    let identity = store.create_tied(&username, passphrase.as_bytes(), device.as_ref()).inspect_err(|_| {
        if let Some(device) = &device {
            store.discard_device(device);
        }
    })?;
    drop(passphrase); // used: the chat that may follow goes on for hours
    say_warnings(store);
    allow_looking(store, agreed() != Some(false))?;
    follow_permission(store)?;
    warn_if_unanchored(store);
    println!("Created your identity in {}.\n", store.home.display());
    if !interactive() {
        println!("Next, make your address on Tor, where friends reach you, and your invite code: chatty direct on");
        return Ok(());
    }
    go_direct(store)?;
    show_invite(store)?;
    println!("Your safety number, to compare with friends on a call: {}\n", identity.public().fingerprint());
    add_first_friend(store)?;
    println!();
    cmd_chat(&ChatArgs::default(), store, Some(identity)) // unlocked already: no second passphrase
}

/// Whether Chatty may look at other programs and at devices, in your signed store: the page asked about both at once.
fn allow_looking(store: &KeyStore, allowed: bool) -> Result<()> {
    if store.watch()? != allowed {
        store.set_watch(allowed)?;
    }
    if store.devices()? != allowed {
        store.set_devices(allowed)?;
    }
    Ok(())
}

/// A person at a terminal with room for the full-screen pages.
pub(super) fn pages_fit() -> bool {
    interactive() && std::env::var("TERM").as_deref() != Ok("dumb") && welcome::fits()
}

/// The first run's pages, or, with an `identity` already, those for what is
/// still missing. None: closed before the end. `taken`: the usernames of your other profiles.
pub(super) fn first_run(store: &Arc<KeyStore>, identity: Option<Arc<Identity>>, taken: Vec<String>) -> Result<Option<Arc<Identity>>> {
    let known = identity.is_some();
    harden_process();
    check_startup_risks()?;
    let host = Arc::new(Pages { taken, ..Pages::new(store.clone(), identity) });
    let allowed = Allowed {
        install: agreed() == Some(true) && !install::installed(),
        watch: if known { store.watch()? } else { agreed() != Some(false) },
    };
    let end = welcome::first_run(host.clone(), allowed, known);
    host.drop_device(); // one that was left before its code was written down
    let end = end?;
    let identity = host.identity.lock().unwrap().take();
    Ok(identity.filter(|_| end == End::Done))
}

/// What the full-screen pages lead to.
pub(super) struct Pages {
    store: Arc<KeyStore>,
    identity: Mutex<Option<Arc<Identity>>>,
    /// What the new key will be tied to, and its code, until the key is made.
    device: Mutex<Option<(DeviceKey, RecoveryCode)>>,
    /// Why there is no such thing, though there is a keyring. Told once.
    not_tied: Mutex<Option<Trouble>>,
    /// The usernames of your other profiles.
    pub(super) taken: Vec<String>,
    /// There was no key yet when the pages opened.
    new: bool,
}

impl Pages {
    pub(super) fn new(store: Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Pages {
        let new = !store.exists();
        Pages { store, identity: Mutex::new(identity), device: Mutex::default(), not_tied: Mutex::default(), taken: vec![], new }
    }

    fn drop_device(&self) {
        if let Some((device, _)) = self.device.lock().unwrap().take() {
            self.store.discard_device(&device);
        }
    }

    fn made(&self, you: Option<(String, Zeroizing<String>)>, allowed: Allowed, doing: &dyn Fn(&str)) -> Result<(Option<Me>, Vec<Trouble>)> {
        let store = &self.store;
        if let Some((name, passphrase)) = you {
            let device = self.device.lock().unwrap();
            let made = store.create_tied(&name, passphrase.as_bytes(), device.as_ref().map(|(device, _)| device));
            drop(device);
            self.drop_device(); // (one that the key uses stays)
            *self.identity.lock().unwrap() = Some(made?);
        }
        if self.new {
            allow_looking(store, allowed.watch)?; // (one that is set up has what you chose)
        }
        follow_permission(store)?;
        let mut troubles: Vec<Trouble> = self.not_tied.lock().unwrap().take().into_iter().collect();
        if allowed.install && !install::installed() {
            doing("Installing Chatty");
            troubles.extend(install::install().err().map(|e| format!("Chatty could not install itself: {e}.")));
        }
        if store.direct()?.is_none() && tor_bundle::find().is_none() {
            doing("Getting Tor");
            let got = tor_bundle::get_asked(&|percent| doing(&format!("Getting Tor from torproject.org: {percent}%")));
            troubles.extend(got.err().map(|e| format!("Chatty {e}.")));
        }
        let have_tor = tor_bundle::find().is_some();
        if have_tor && store.direct()?.is_none() {
            doing("Making your address on Tor");
            troubles.extend(make_inbox(store).err().map(|e| format!("Your address on Tor could not be made: {e}.")));
            remember_own_tor(store);
            troubles.extend(tor_bundle::note().map(|note| format!("Note: {note}.")));
        }
        troubles.extend(store.take_warnings().into_iter().map(|warning| format!("Note: {warning}.")));
        let key = store.public_key()?;
        let me = match store.direct()? {
            Some(_) => Some(Me { key, code: store.invite()?.encode() }),
            None => None,
        };
        Ok((me, troubles))
    }

    fn refusal(&self, invite: &Invite) -> std::result::Result<Option<String>, KeyStoreError> {
        let (name, own) = (&invite.username, self.store.snapshot()?);
        Ok(if *name == own.username || invite.key == own.public_key {
            Some("That is your own code. Send it to your friend, and paste theirs here.".into())
        } else {
            match own.contacts.get(name) {
                Some(key) if *key != invite.key => {
                    Some(format!("You have another {name} already, with a different key. If this one is right, remove the old one first."))
                }
                _ => None,
            }
        })
    }
}

impl welcome::Host for Pages {
    fn name(&self, typed: &str) -> std::result::Result<String, String> {
        let name = plain_username(typed).ok_or("Use letters a to z, digits and _.")?;
        refuse_taken(&name, &self.taken).map_err(|why| why + ".")?;
        Ok(name)
    }

    fn recovery(&self) -> Option<Zeroizing<String>> {
        self.drop_device();
        if !self.store.can_tie() {
            return None; // the chat says so
        }
        match self.store.new_device() {
            Ok((device, code)) => {
                let text = code.text();
                *self.device.lock().unwrap() = Some((device, code));
                Some(text)
            }
            Err(e) => {
                let later = "Your passphrase alone opens it. To tie it later: chatty recovery-code";
                *self.not_tied.lock().unwrap() = Some(format!("Your key could not be tied to this computer: {e}. {later}"));
                None
            }
        }
    }

    fn written(&self, typed: &str) -> std::result::Result<(), Trouble> {
        let typed = RecoveryCode::parse(typed).map_err(|e| format!("{}{}.", e[..1].to_uppercase(), &e[1..]))?;
        match &*self.device.lock().unwrap() {
            Some((_, code)) if *code == typed => Ok(()),
            _ => Err("That is another code than the one shown.".into()),
        }
    }

    fn without_recovery(&self) {
        self.drop_device();
    }

    fn make(
        &self,
        you: Option<(String, Zeroizing<String>)>,
        allowed: Allowed,
        doing: &dyn Fn(&str),
    ) -> std::result::Result<(Option<Me>, Vec<Trouble>), Trouble> {
        self.made(you, allowed, doing).map_err(|e| format!("{e}."))
    }

    fn check(&self, invite: &Invite) -> std::result::Result<Option<Relay>, Trouble> {
        self.refusal(invite).map_err(|e| e.to_string())?.map_or(Ok(()), Err)?;
        if !replaces(&self.store, invite).map_err(|e| e.to_string())? {
            return Ok(None);
        }
        self.store.inbox(&invite.username).map_err(|e| e.to_string())
    }

    fn add(&self, invite: &Invite, replacing: Option<&Relay>) -> std::result::Result<(), Trouble> {
        if welcome::Host::check(self, invite)?.as_ref() != replacing {
            return Err(format!("{}'s address changed in the meantime. Paste their code again.", invite.username));
        }
        self.store.add_contact(&invite.username, invite.key).map_err(|e| e.to_string())?;
        self.store.set_address(&invite.username, invite.inbox.clone(), invite.client).map_err(|e| e.to_string())
    }

    fn copy(&self, code: &str) -> bool {
        install::copy(code)
    }

    fn unlock(&self, passphrase: Typed) -> std::result::Result<(), Trouble> {
        let identity = passphrase.open(&self.store, |passphrase| self.store.unlock(passphrase)).map_err(|e| e.to_string())?;
        *self.identity.lock().unwrap() = Some(identity);
        Ok(())
    }
}

/// Unlock on a full-screen page. None: closed instead.
pub(super) fn unlock_page(store: &Arc<KeyStore>) -> Result<Option<Arc<Identity>>> {
    await_permission(store);
    harden_process();
    tell_of_attack(true);
    check_startup_risks()?;
    let host = Arc::new(Pages::new(store.clone(), None));
    if welcome::unlock(host.clone())? == End::Left {
        return Ok(None);
    }
    let identity = host.identity.lock().unwrap().take();
    follow_permission(store)?;
    Ok(identity)
}

/// Add the friend whose invite code you have, if you have one. `store` must be unlocked.
pub(super) fn add_first_friend(store: &KeyStore) -> Result<()> {
    if let Some(invite) = ask_invite() {
        match confirm_safety_number(&invite.username, &invite.key, false).and_then(|()| add_invited(store, &invite, true)) {
            Err(CliError::Message(e)) => println!("{e}. You can add them later with: chatty add <code>"),
            other => return other,
        }
    }
    Ok(())
}

pub(super) fn ask_invite() -> Option<Invite> {
    loop {
        match ask("If a friend sent you an invite code, paste it here (or just press Enter): ") {
            Ok(code) if code.is_empty() => return None,
            Ok(code) => match Invite::decode(&code) {
                Ok(invite) => return Some(invite),
                Err(e) => println!("{e}. Try again."),
            },
            Err(_) => {
                println!(); // input ended: your identity exists, so finish as if no code was given
                return None;
            }
        }
    }
}

pub(super) fn ask_username(taken: &[String]) -> Result<String> {
    let mut suggested = words::username();
    loop {
        let typed = ask(&format!("Pick a username (1-32 of a-z, 0-9, _), or press Enter for {suggested} (? for another): "))?;
        if typed == "?" {
            suggested = words::username();
            continue;
        }
        let name = username_from(if typed.is_empty() { &suggested } else { &typed });
        match name.and_then(|name| refuse_taken(&name, taken).map(|()| name).map_err(CliError::Message)) {
            Ok(name) => return Ok(name),
            Err(e) => println!("{e}."),
        }
    }
}

/// A username made from a name as you typed it, if one can be: lowercase,
/// accented Latin letters as their plain letter (š as s), anything else but
/// a-z, 0-9 and _ as _. None for a name with nothing usable in it.
/// You see it before it is used.
pub fn plain_username(typed: &str) -> Option<String> {
    let name: String = typed
        .chars()
        .flat_map(char::to_lowercase)
        .filter_map(plain_letter)
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' })
        .take(protocol::MAX_USERNAME)
        .collect();
    let name = name.trim_matches('_').to_owned();
    valid_username(&name).then_some(name)
}

/// The plain letter of a common accented Latin letter; other characters as they are, except combining marks (dropped).
pub(super) fn plain_letter(c: char) -> Option<char> {
    const ACCENTED: [(&str, char); 19] = [
        ("àáâãäåāăą", 'a'),
        ("çćĉċč", 'c'),
        ("ďđ", 'd'),
        ("èéêëēĕėęě", 'e'),
        ("ĝğġģ", 'g'),
        ("ĥħ", 'h'),
        ("ìíîïĩīĭįı", 'i'),
        ("ĵ", 'j'),
        ("ķ", 'k'),
        ("ĺļľŀł", 'l'),
        ("ñńņňŉ", 'n'),
        ("òóôõöøōŏő", 'o'),
        ("ŕŗř", 'r'),
        ("śŝşšß", 's'),
        ("ţťŧ", 't'),
        ("ùúûüũūŭůűų", 'u'),
        ("ŵ", 'w'),
        ("ýÿŷ", 'y'),
        ("źżž", 'z'),
    ];
    if ('\u{300}'..='\u{36f}').contains(&c) {
        return None; // a combining accent, as in a decomposed "s" + "ˇ"
    }
    Some(ACCENTED.iter().find(|(letters, _)| letters.contains(c)).map_or(c, |(_, plain)| *plain))
}

/// Your username as you typed it at setup, in lowercase (and you are told so).
/// Only ASCII capitals are lowered: other characters never turn into a name you did not type.
pub fn username_from(typed: &str) -> Result<String> {
    let name = if typed.is_ascii() { typed.to_ascii_lowercase() } else { typed.to_owned() };
    if !valid_username(&name) {
        return fail(format!(
            "'{typed}' does not work as a username. Use 1 to 32 letters a-z, digits 0-9 and _ (no spaces, no accented letters)"
        ));
    }
    if name != typed {
        println!("Usernames are lowercase: using {name}");
    }
    Ok(name)
}
