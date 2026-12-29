// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty setup`: the first run, as full-screen pages or as plain questions.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::app::Guard;
use crate::crypto::{DeviceKey, Identity};
use crate::hardening::harden_process;
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Relay};
use crate::profiles::{self, Open};
use crate::protocol::{self, valid_username};
use crate::ui::Window;
use crate::vault::RecoveryCode;
use crate::welcome::{self, Allowed, End, Me, Trouble};
use crate::{install, tor_bundle, words};

use super::*;

pub(super) fn cmd_setup(store: &Arc<KeyStore>) -> Result<()> {
    if store.exists() && windowed() {
        return cmd_chat(&ChatArgs::default(), store, None);
    }
    if store.exists() {
        return fail(format!("you are already set up in {}. Start chatting with: chatty", store.home.display()));
    }
    store.can_create()?; // before you are asked anything
    if let Some(done) = in_window(|window| set_up_in(window, store)) {
        return match done? {
            Some(identity) => cmd_chat(&ChatArgs::default(), store, Some(identity)),
            None => Ok(()),
        };
    }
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
    /// There is a key after all, so its folder was asked whether to look for spy tools.
    found: AtomicBool,
    /// They are in Chatty's own window, where no command can be typed.
    windowed: bool,
}

impl Pages {
    pub(super) fn new(store: Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Pages {
        let new = !store.exists();
        Pages {
            store,
            identity: Mutex::new(identity),
            device: Mutex::default(),
            not_tied: Mutex::default(),
            taken: vec![],
            new,
            found: AtomicBool::new(false),
            windowed: false,
        }
    }

    fn drop_device(&self) {
        if let Some((device, _)) = self.device.lock().unwrap().take() {
            self.store.discard_device(&device);
        }
    }

    /// What went wrong, as it can be said where the pages are.
    fn words(&self, text: String) -> Trouble {
        if self.windowed {
            for_window(&text)
        } else {
            text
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
            troubles.extend(install_here().err().map(|e| format!("Chatty could not install itself: {e}.")));
        }
        if store.direct()?.is_none() && tor_bundle::find().is_none() {
            doing("Getting Tor from torproject.org");
            let got = get_tor(true, &|percent| doing(&format!("Getting Tor from torproject.org: {percent}%")));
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
        let made = self.made(you, allowed, doing).map_err(|e| self.words(format!("{e}.")))?;
        Ok((made.0, made.1.into_iter().map(|trouble| self.words(trouble)).collect()))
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
        let identity = passphrase.open(&self.store, |passphrase| self.store.unlock(passphrase)).map_err(|e| self.words(e.to_string()))?;
        *self.identity.lock().unwrap() = Some(identity);
        Ok(())
    }
}

impl own::Own for Pages {
    fn guard(&self) -> Guard {
        match off_by_note() {
            true => Guard::Off,
            false if self.store.exists() => Guard::On(None), // (your signed store knows, once it is open)
            false => guard_so_far(),
        }
    }

    fn takes(&self) -> own::Takes {
        guard_takes()
    }

    fn enable(&self) -> std::result::Result<bool, Trouble> {
        agree_in_window(&self.store).map_err(|why| for_window(&why))
    }

    fn allowed(&self) -> Allowed {
        let agreed = agreed() == Some(true);
        // (the first page says so above Start; with keys already there, that page never came)
        Allowed { install: (self.new || agreed) && !install::installed(), watch: agreed }
    }

    fn is_made(&self) -> bool {
        self.store.exists()
    }

    fn recovers(&self) -> std::result::Result<own::Recovers, Trouble> {
        if !self.store.exists() {
            return Ok(own::Recovers::NoFolder(self.store.home.display().to_string()));
        }
        if self.new && !self.found.swap(true, Ordering::SeqCst) {
            look_as_noted(&self.store); // (your old folder has come only now)
        }
        Ok(match self.store.is_tied().map_err(|e| for_window(&e.to_string()))? {
            true => own::Recovers::Tied { untie: !self.store.can_tie() },
            false => own::Recovers::Alone,
        })
    }

    fn recover(&self, code: &str, passphrase: Typed, untie: bool) -> std::result::Result<(), Trouble> {
        let code = RecoveryCode::parse(code).map_err(|e| for_window(&e))?;
        self.store.recover(&code, passphrase.text.as_bytes(), untie).map_err(|e| for_window(&e.to_string()))?;
        welcome::Host::unlock(self, passphrase)
    }

    fn looks(&self) -> Option<own::Looks> {
        looks_first()
    }

    fn profile(&self) -> Option<String> {
        profiles::is_profile(&self.store.home).then(|| profiles::name_of(&self.store.home))
    }
}

/// The first start in Chatty's own window. None: you closed it before the end.
fn set_up_in(window: &mut Window, store: &Arc<KeyStore>) -> Result<Option<Arc<Identity>>> {
    if !check_startup_risks_in(window)? {
        return Ok(None);
    }
    let Some(taken) = meet_others_in(window, store)? else { return Ok(None) };
    let Some(identity) = first_run_in(window, store, None, taken)? else { return Ok(None) };
    // (a key that was there already, opened with a recovery code, has settings of its own)
    Ok(follow_permission_in(window, store)?.then_some(identity))
}

/// Do as your signed store says, now that it is open. False: something turned Chatty Guard off, and you would rather stop.
fn follow_permission_in(window: &mut Window, store: &KeyStore) -> Result<bool> {
    // The file that kept Chatty from looking is only what you chose if your signed store says the same.
    let planted = off_by_note() && agreed() != Some(true) && store.watch()?;
    follow_permission(store)?; // (it looks now, and that file is gone)
    if !planted {
        return Ok(true);
    }
    let text = [
        "A file in your Chatty folder said that you don't want Chatty to look for spy tools. You never chose that.",
        "Another program may have put it there, to read your passphrase as you typed it. The file is gone, and Chatty looks again.",
        "If you go on, change your passphrase in Settings once you trust this computer.",
    ];
    let title = "Something turned Chatty Guard off".into();
    let asked = own::Asked { title, text: text.map(Into::into).into(), no: "Close Chatty", yes: "Go on" };
    Ok(own::question(window, asked)?)
}

fn first_run_in(
    window: &mut Window,
    store: &Arc<KeyStore>,
    identity: Option<Arc<Identity>>,
    taken: Vec<String>,
) -> Result<Option<Arc<Identity>>> {
    let known = identity.is_some();
    let host = Arc::new(Pages { taken, windowed: true, ..Pages::new(store.clone(), identity) });
    let end = own::first_run(window, host.clone(), known);
    host.drop_device();
    let end = end?;
    let identity = host.identity.lock().unwrap().take();
    Ok(identity.filter(|_| end == End::Done))
}

fn unlock_in(window: &mut Window, store: &Arc<KeyStore>) -> Result<Option<Arc<Identity>>> {
    await_permission(store);
    if !check_startup_risks_in(window)? {
        return Ok(None);
    }
    let host = Arc::new(Pages { windowed: true, ..Pages::new(store.clone(), None) });
    if own::unlock(window, host.clone())? == End::Left {
        return Ok(None);
    }
    let identity = host.identity.lock().unwrap().take();
    Ok(if follow_permission_in(window, store)? { identity } else { None })
}

/// All that comes before the chat, in Chatty's own window: your identity, and what tells your other profiles that you are
/// online, if you are to be. None: you closed it.
pub(super) fn before_chat_in(
    window: &mut Window,
    store: &Arc<KeyStore>,
    identity: Option<Arc<Identity>>,
    offline: bool,
) -> Result<Option<(Arc<Identity>, Option<Open>)>> {
    let identity = match identity {
        Some(identity) => Some(identity),
        None if store.exists() => unlock_in(window, store)?,
        None => return Err(not_set_up(store)),
    };
    let identity = match identity {
        // The first run was left before its end, or you come from a relay: go on from there.
        Some(identity) if store.direct()?.is_none() => first_run_in(window, store, Some(identity), vec![])?,
        identity => identity,
    };
    let Some(identity) = identity else { return Ok(None) };
    let open = if offline { None } else { go_online_in(window, store)? };
    Ok(Some((identity, open)))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SCRYPT_LOG_N_MIN;
    use crate::keystore::NullAnchor;
    use crate::vault::MemoryKeeper;
    use crate::welcome::own::{Own, Recovers};

    const PASS: &str = "correct horse battery";

    /// The pages of a store in `home`, on a computer with this keyring.
    fn pages(home: &std::path::Path, keyring: Option<&MemoryKeeper>) -> Pages {
        let store = KeyStore::with_anchor(home, Box::new(NullAnchor)).with_kdf_cost(SCRYPT_LOG_N_MIN);
        let store = match keyring {
            Some(keyring) => store.with_keeper(Box::new(keyring.clone())),
            None => store,
        };
        Pages { windowed: true, ..Pages::new(Arc::new(store), None) }
    }

    fn typed(text: &str) -> Typed {
        Typed { text: Zeroizing::new(text.into()), ..Typed::default() }
    }

    #[test]
    fn a_recovery_code_opens_the_old_folder_on_a_new_computer() {
        let dir = tempfile::tempdir().unwrap();
        let old = MemoryKeeper::default();
        let first = pages(dir.path(), Some(&old));
        assert_eq!(first.recovers(), Ok(Recovers::NoFolder(dir.path().display().to_string())));
        assert!(!first.is_made());
        let code = welcome::Host::recovery(&first).unwrap();
        let device = first.device.lock().unwrap().take().unwrap().0;
        first.store.create_tied("alice", PASS.as_bytes(), Some(&device)).unwrap();

        let new = pages(dir.path(), Some(&MemoryKeeper::default()));
        assert_eq!(new.recovers(), Ok(Recovers::Tied { untie: false }));
        let why = welcome::Host::unlock(&new, typed(PASS)).unwrap_err();
        assert!(why.contains("Your recovery code opens it") && !why.contains("chatty recover"), "{why}");
        assert!(new.recover("nonsense", typed(PASS), false).unwrap_err().starts_with(|c: char| !c.is_lowercase()));
        assert!(new.recover(&code, typed("another one"), false).is_err());
        assert!(new.identity.lock().unwrap().is_none());
        new.recover(&code, typed(PASS), false).unwrap();
        assert!(new.identity.lock().unwrap().take().is_some());
        welcome::Host::unlock(&pages(dir.path(), Some(&old)), typed(PASS)).unwrap();

        // Without a keyring the passphrase alone opens it from then on.
        let bare = pages(dir.path(), None);
        assert_eq!(bare.recovers(), Ok(Recovers::Tied { untie: true }));
        bare.recover(&code, typed(PASS), true).unwrap();
        assert_eq!(bare.recovers(), Ok(Recovers::Alone));
    }

    #[test]
    fn above_the_passphrase_it_says_if_a_file_keeps_chatty_from_looking() {
        let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        use crate::ui::{tests::words, window::tests::window};
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::with_anchor(dir.path(), Box::new(NullAnchor)).with_kdf_cost(SCRYPT_LOG_N_MIN);
        store.create("alice", PASS.as_bytes()).unwrap();
        std::fs::write(dir.path().join(NOT_WATCHING), b"").unwrap();
        await_permission(&store);
        let host = Arc::new(pages(dir.path(), None));
        let (mut glass, seen, happens) = window((960, 640));
        happens.try_send(crate::surface::FromWindow::Closed).unwrap();
        assert_eq!(own::unlock(&mut glass, host.clone()).unwrap(), End::Left);
        let page = words(&seen.picture().unwrap());
        assert!(page.contains("Look first") && page.contains("Passphrase"), "{page}");
        assert!(!crate::integrity::watching_others());
        // (whether a tool runs here is not for this test to say)
        if host.looks().unwrap()().is_ok() {
            assert!(crate::integrity::watching_others() && host.looks().is_none(), "it looks from then on");
        }
        crate::integrity::watch_others(true);
    }

    #[test]
    fn a_window_is_told_no_command_and_whole_sentences() {
        let tied = "Your key could not be tied: no room. Your passphrase alone opens it. To tie it later: chatty recovery-code";
        let said = for_window(tied);
        assert!(said.ends_with("make a recovery code in Settings.") && !said.contains("chatty recovery-code"), "{said}");
        assert_eq!(for_window("the clock is not set"), "The clock is not set.");
        assert_eq!(for_window("Is it on?"), "Is it on?");
        assert_eq!(for_window(""), ".");
    }
}
