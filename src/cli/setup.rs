//! `chatty setup`: the first run, as full-screen pages or as plain questions.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::crypto::Identity;
use crate::hardening::harden_process;
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError};
use crate::protocol::{self, valid_username};
use crate::welcome::{self, Allowed, End, Me, Trouble};
use crate::{install, tor_bundle};

use super::*;

pub(super) fn cmd_setup(store: &Arc<KeyStore>) -> Result<()> {
    if store.exists() {
        return fail(format!("you are already set up in {}. Start chatting with: chatty", store.home.display()));
    }
    store.can_create()?; // before you are asked anything
    if pages_fit() {
        return match first_run(store, None)? {
            Some(identity) => cmd_chat(&ChatArgs::default(), store, Some(identity)),
            None => Ok(()),
        };
    }
    println!("Welcome to Chatty! Three questions and you are ready.\n");
    println!("1/3  Your username: the name your friends see.");
    let username = ask_username()?;
    println!("\n2/3  Your passphrase: at least 8 characters. It locks your keys on this computer,");
    println!("     and Chatty asks for it each time you start. Nobody can recover it for you.");
    let identity = store.create(&username, ask_passphrase(true)?.text.as_bytes())?;
    say_warnings(store);
    follow_permission(store)?;
    warn_if_unanchored(store);
    println!("Created your identity in {}.\n", store.home.display());
    println!("3/3  Your relay: the small server you and your friends chat through. It passes");
    println!("     along messages it cannot read. One of you runs it; the others get there");
    println!("     with that friend's invite code.");
    let hosting_here = choose_relay(store)?;
    let code = Invite::new(&username, *identity.public(), store.relay()?).encode();
    println!("\nAll set. This is your invite code (it is not secret):");
    println!("{code}");
    println!("Your safety number, to compare with friends on a call: {}", identity.public().fingerprint());
    if store.relay()?.is_none() {
        println!(
            "To chat you need a relay: add the invite of a friend who runs one ('chatty add <code>'), or run one on this \
             computer ('chatty host')."
        );
        return Ok(());
    }
    if hosting_here {
        println!(
            "Send your invite code to your friends. Chatty runs your relay while it is open, and when a friend connects, \
             the chat asks you to let them in. (For a relay that runs on its own, use 'chatty serve'.)"
        );
    } else {
        println!("When you connect, the friend who runs the relay is asked to let you in.");
    }
    if !interactive() {
        println!("Start chatting with: chatty");
        return Ok(());
    }
    println!();
    cmd_chat(&ChatArgs::default(), store, Some(identity)) // unlocked already: no second passphrase
}

/// A person at a terminal with room for the full-screen pages.
pub(super) fn pages_fit() -> bool {
    interactive() && std::env::var("TERM").as_deref() != Ok("dumb") && welcome::fits()
}

/// The first run's pages, or, with an `identity` already, those for what is
/// still missing. None: closed before the end.
pub(super) fn first_run(store: &Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Result<Option<Arc<Identity>>> {
    let known = identity.is_some();
    if !known {
        crate::integrity::watch_others(false); // not before you have seen that it does
    }
    harden_process();
    check_startup_risks()?;
    let host = Arc::new(Pages { store: store.clone(), identity: Mutex::new(identity) });
    let allowed =
        Allowed { install: (!install::installed()).then_some(true), private: true, watch: !known || store.watch().unwrap_or(false) };
    let login = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok();
    let end = welcome::first_run(host.clone(), allowed, suggested_username(login.as_deref()), known)?;
    let identity = host.identity.lock().unwrap().take();
    Ok(identity.filter(|_| end == End::Done))
}

/// What the full-screen pages lead to.
pub(super) struct Pages {
    store: Arc<KeyStore>,
    identity: Mutex<Option<Arc<Identity>>>,
}

impl Pages {
    fn made(&self, you: Option<(String, Zeroizing<String>)>, allowed: Allowed, doing: &dyn Fn(&str)) -> Result<(Me, Vec<Trouble>)> {
        let store = &self.store;
        if let Some((name, passphrase)) = you {
            *self.identity.lock().unwrap() = Some(store.create(&name, passphrase.as_bytes())?);
        }
        if store.watch()? != allowed.watch {
            store.set_watch(allowed.watch)?;
        }
        if store.devices()? != allowed.watch {
            store.set_devices(allowed.watch)?; // the page asks about both at once
        }
        follow_permission(store)?;
        let mut troubles = Vec::new();
        if allowed.install == Some(true) && !install::installed() {
            doing("Installing Chatty");
            troubles.extend(install::install().err().map(|e| format!("Chatty could not install itself: {e}.")));
        }
        if allowed.private && store.direct()?.is_none() && tor_bundle::find().is_none() {
            doing("Getting Tor");
            let got = tor_bundle::get(&|percent| doing(&format!("Getting Tor from torproject.org: {percent}%")));
            troubles.extend(got.err().map(|e| format!("Chatty {e}.")));
        }
        let have_tor = tor_bundle::find().is_some();
        if allowed.private && have_tor && store.direct()?.is_none() {
            doing("Making your private address, through Tor");
            troubles.extend(make_inbox(store).err().map(|e| format!("Your private address could not be made: {e}.")));
        }
        troubles.extend(store.take_warnings().into_iter().map(|warning| format!("Note: {warning}.")));
        let key = store.public_key()?;
        Ok((Me { key, code: own_invite(store, key)?.encode() }, troubles))
    }

    fn refusal(&self, invite: &Invite) -> std::result::Result<Option<String>, KeyStoreError> {
        let (name, own) = (&invite.username, self.store.snapshot()?);
        Ok(if *name == own.username || invite.key == own.public_key {
            Some("That is your own code. Send it to your friend, and paste theirs here.".into())
        } else if invite.inbox().is_none() {
            Some(format!("{name}'s Chatty goes through a relay. Ask them to run 'chatty direct on', and to send you the new code."))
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
        suggested_username(Some(typed)).ok_or_else(|| "Use letters a to z, digits and _.".into())
    }

    fn make(
        &self,
        you: Option<(String, Zeroizing<String>)>,
        allowed: Allowed,
        doing: &dyn Fn(&str),
    ) -> std::result::Result<(Me, Vec<Trouble>), Trouble> {
        self.made(you, allowed, doing).map_err(|e| format!("{e}."))
    }

    fn check(&self, invite: &Invite) -> std::result::Result<(), Trouble> {
        self.refusal(invite).map_err(|e| e.to_string())?.map_or(Ok(()), Err)
    }

    fn add(&self, invite: &Invite) -> std::result::Result<(), Trouble> {
        welcome::Host::check(self, invite)?;
        self.store.add_contact(&invite.username, invite.key).map_err(|e| e.to_string())?;
        self.store.set_inbox(&invite.username, invite.inbox().cloned()).map_err(|e| e.to_string())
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
    check_startup_risks()?;
    let host = Arc::new(Pages { store: store.clone(), identity: Mutex::new(None) });
    if welcome::unlock(host.clone())? == End::Left {
        return Ok(None);
    }
    let identity = host.identity.lock().unwrap().take();
    follow_permission(store)?;
    Ok(identity)
}

/// Get a relay: from a friend's invite (adding that friend), or by running one here.
/// Returns whether this computer is now the relay. `store` must be unlocked.
pub(super) fn choose_relay(store: &Arc<KeyStore>) -> Result<bool> {
    if let Some(invite) = ask_invite() {
        let added = verify_invite(&invite, false).and_then(|()| add_invited(store, &invite, true));
        if let Err(CliError::Message(e)) = added {
            println!("{e}. You can add them later with: chatty add <code>");
        }
    }
    if store.relay()?.is_some() || !ask_to_host() {
        return Ok(false);
    }
    match host_relay(store, DEFAULT_PORT, None) {
        Ok((_, address)) => {
            close_port(address, DEFAULT_PORT); // the chat opens it again when its relay starts
            Ok(true)
        }
        Err(CliError::Message(e)) => {
            // your identity is made: finish, and say how to go on
            println!("{e}. Or try again later: chatty host");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

pub(super) fn ask_to_host() -> bool {
    println!("\nNo invite code? Then you can be the one who runs the relay, on this computer.");
    println!("Friends can chat while it runs (while Chatty is open here).");
    match confirm("Will you run the relay on this computer? (Chatty finds your address and sets it up)") {
        Ok(yes) => yes,
        Err(_) => {
            println!(); // input ended: finish without one
            false
        }
    }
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

pub(super) fn ask_username() -> Result<String> {
    let suggested = suggested_username(std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok().as_deref());
    loop {
        let typed = match &suggested {
            Some(name) => match ask(&format!("Pick a username (1-32 of a-z, 0-9, _), or press Enter for {name}: "))? {
                typed if typed.is_empty() => name.clone(),
                typed => typed,
            },
            None => ask("Pick a username (1-32 of a-z, 0-9, _): ")?,
        };
        match username_from(&typed) {
            Ok(name) => return Ok(name),
            Err(e) => println!("{e}."),
        }
    }
}

/// A username made from your login name on this computer, if one can be:
/// lowercase, accented Latin letters as their plain letter (š as s), anything
/// else but a-z, 0-9 and _ as _. None for a name with nothing usable in it.
/// Only a suggestion: you see it, and can type another.
pub fn suggested_username(login: Option<&str>) -> Option<String> {
    let name: String = login?
        .chars()
        .flat_map(char::to_lowercase)
        .filter_map(plain_letter)
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' })
        .take(protocol::MAX_USERNAME)
        .collect();
    let name = name.trim_matches('_').to_owned();
    (valid_username(&name) && name != "root").then_some(name)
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
