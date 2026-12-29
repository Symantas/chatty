// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty --profile` and `chatty profile`: separate identities, kept apart (see `crate::profiles`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::bridges;
use crate::keystore::{make_private_dir, write_private, KeyStore};
use crate::profiles::{self, name_of, Open};
use crate::protocol::printable;
use crate::ui::Window;

use super::*;

/// Before any home is used: bring the profiles that are still in the Chatty home `home` out of it.
pub(super) fn move_beside(home: &Path) {
    #[cfg(unix)]
    if !std::fs::metadata(home).is_ok_and(|info| std::os::unix::fs::MetadataExt::uid(&info) == crate::hardening::euid()) {
        return; // another user's (you are root, say): in a folder of yours they could not reach them
    }
    let said: Vec<String> = profiles::move_beside(home).iter().map(|line| printable(line, 1000)).collect();
    if !said.is_empty() && windowed() {
        MOVED.lock().unwrap_or_else(|e| e.into_inner()).extend(said);
    } else {
        said.iter().for_each(|line| eprintln!("{line}"));
    }
}

/// What the move came to, until there is a chat to say it in.
static MOVED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// It is said once.
pub(super) fn moved() -> Vec<String> {
    std::mem::take(&mut *MOVED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// The home of the profile called `name`, which must be there: a mistyped name makes no new one.
pub(super) fn profile_home(home: &Path, name: &str) -> Result<PathBuf> {
    if name == profiles::DEFAULT {
        return Ok(profiles::base(home));
    }
    let path = profiles::path(&profiles::base(home), name).map_err(CliError::Message)?;
    match std::fs::symlink_metadata(&path) {
        Ok(found) if found.is_dir() => Ok(path),
        _ => fail(format!("you have no profile '{name}'. To make it: chatty profile create {name}")),
    }
}

/// Make room for a new profile: setup goes on in the folder returned.
pub(super) fn create_profile(home: &Path, name: &str) -> Result<PathBuf> {
    let base = profiles::base(home);
    let path = profiles::path(&base, name).map_err(CliError::Message)?;
    if KeyStore::new(&path).exists() {
        return fail(format!("you have a profile '{name}' already. To open it: chatty --profile {name}"));
    }
    let path = profiles::make(&base, name).map_err(CliError::Message)?;
    if windowed() {
        return Ok(path);
    }
    println!("Making your profile '{name}', with a key, passphrase, contacts and address of its own.");
    println!("To open it from now on: chatty --profile {name}   (every other command takes --profile too)\n");
    Ok(path)
}

pub(super) fn cmd_profiles(store: &KeyStore) -> Result<()> {
    let base = profiles::base(&store.home);
    let mut homes = profiles::profile_homes(&base)?;
    homes.insert(0, base);
    for home in homes {
        let state = if KeyStore::new(&home).exists() { "" } else { "  (not set up yet)" };
        println!("  {}{state}", name_of(&home));
    }
    println!("To open one: chatty --profile NAME. To make another: chatty profile create NAME");
    Ok(())
}

/// Two profiles with the same key, address or certificate are one person to everybody: go no further.
pub(super) fn keep_apart(command: &Command, store: &KeyStore) -> Result<()> {
    if !matches!(command, Command::Chat(_) | Command::Direct { .. } | Command::Invite) {
        return Ok(());
    }
    match profiles::shared_with(&store.home)? {
        None => Ok(()),
        Some((other, what)) => fail(format!(
            "this profile has the same {what} as your profile '{other}', as a copied folder does: friends would see that both are you. \
             Nothing was started. Remove the copy ({}, if that is it), and make a new profile instead: chatty profile create NAME",
            store.home.display()
        )),
    }
}

/// Before a new identity is made beside others: the usernames it must not have. They are in
/// encrypted lists, so each of those is unlocked for a moment. Bridges you use there are used here too.
pub(super) fn meet_others(store: &KeyStore) -> Result<Vec<String>> {
    let others = profiles::others(&store.home)?;
    let mut taken = Vec::new();
    let mut known = plain_bridges(store);
    if !others.is_empty() {
        println!("So that nobody can connect this profile with your others, it needs another username than they have.");
        println!("Their names are encrypted: give the passphrase of each, or press Enter to see to it yourself.\n");
    }
    for home in others {
        let (other, name) = (KeyStore::new(&home), name_of(&home));
        await_permission(&other);
        println!("Your profile '{name}':");
        loop {
            let typed = ask_passphrase()?;
            if typed.text.is_empty() {
                println!(
                    "Not checked. Take another username than in '{name}'. If '{name}' reaches Tor through bridges, this profile does not"
                );
                println!("know them: stop now (Ctrl-C) and put them in {} first.\n", store.home.join(bridges::FILE).display());
                break;
            }
            match typed.open(&other, |passphrase| other.unlock(passphrase)) {
                Ok(_) => {
                    other.drop_private_key();
                    taken.push(other.username()?);
                    known = other.bridges()?.map(String::into_bytes).or(known);
                    println!();
                    break;
                }
                Err(e) if interactive() => println!("{e}. Try again."),
                Err(e) => return Err(e.into()),
            }
        }
    }
    if use_bridges(store, known)? {
        println!("This profile reaches Tor through the same bridges as your other one. To change that: chatty bridges\n");
    }
    Ok(taken)
}

/// The bridges in the plain file of the default profile. (What is wrong with it is said when Tor is to start.)
fn plain_bridges(store: &KeyStore) -> Option<Vec<u8>> {
    std::fs::read(profiles::base(&store.home).join(bridges::FILE)).ok()
}

/// Have the new profile in `store` reach Tor as your other one does. Whether there was anything to do.
fn use_bridges(store: &KeyStore, known: Option<Vec<u8>>) -> Result<bool> {
    let here = store.home.join(bridges::FILE);
    let Some(known) = known.filter(|_| profiles::is_profile(&store.home) && std::fs::symlink_metadata(&here).is_err()) else {
        return Ok(false);
    };
    make_private_dir(&store.home)?;
    write_private(&here, &known)?;
    Ok(true)
}

/// The same as [`meet_others`], in Chatty's own window. None: you closed it.
pub(super) fn meet_others_in(window: &mut Window, store: &KeyStore) -> Result<Option<Vec<String>>> {
    let met = Arc::new(Mutex::new((Vec::new(), plain_bridges(store))));
    for home in profiles::others(&store.home)? {
        look_as_noted(&KeyStore::new(&home));
        let found = met.clone();
        let name = name_of(&home);
        let opens = move |typed: Typed| {
            let other = KeyStore::new(&home);
            let opened = typed.open(&other, |passphrase| other.unlock(passphrase)).and_then(|identity| {
                drop(identity);
                other.drop_private_key();
                Ok((other.username()?, other.bridges()?))
            });
            let (username, bridges) = opened.map_err(|e| for_window(&e.to_string()))?;
            let mut found = found.lock().unwrap_or_else(|e| e.into_inner());
            found.0.push(username);
            found.1 = bridges.map(String::into_bytes).or(found.1.take());
            Ok(())
        };
        if own::other(window, &name, looks_first(), Arc::new(opens))? == own::Met::Left {
            return Ok(None);
        }
    }
    look_as_noted(store);
    crate::integrity::watch_others(agreed() == Some(true)); // for the new one, as before
    let (taken, known) = std::mem::take(&mut *met.lock().unwrap_or_else(|e| e.into_inner()));
    use_bridges(store, known)?;
    Ok(Some(taken))
}

/// What to say of a username that another profile has.
pub(super) fn refuse_taken(name: &str, taken: &[String]) -> std::result::Result<(), String> {
    if taken.iter().any(|other| other == name) {
        return Err(format!("Another profile of yours is called {name}: with the same name, friends could connect them. Take another"));
    }
    Ok(())
}

/// The profiles that are online beside the one of `store`, and why that matters.
pub(super) fn company(store: &KeyStore) -> Result<Option<String>> {
    let open = profiles::open_beside(&store.home)?;
    Ok((!open.is_empty()).then(|| {
        format!(
            "your profile '{}' is online too. Whoever has the invite codes of both can see them come and go together, and guess that both are you",
            open.join("', '")
        )
    }))
}

/// Tell your other profiles that this one is online, and ask first if one of them is.
pub(super) fn go_online_beside(store: &Arc<KeyStore>) -> Result<Open> {
    let open = Open::tell(&store.home)?; // before looking: of two that start at once, one sees the other
    if let Some(why) = company(store)? {
        if !interactive() {
            return fail(format!("{why}. Close it first, or add --offline"));
        }
        println!("Note: {why}.");
        if !confirm("Go online with this one as well?")? {
            return fail("not started. Close the other one first, or appear offline: --offline");
        }
    }
    Ok(open)
}

/// The same as [`go_online_beside`], asked in Chatty's own window. None: you would rather appear offline.
pub(super) fn go_online_in(window: &mut Window, store: &KeyStore) -> Result<Option<Open>> {
    let open = Open::tell(&store.home)?; // before looking, as there
    let Some(why) = company(store)? else { return Ok(Some(open)) };
    let asked =
        own::Asked { title: "Go online with this profile too?".into(), text: vec![for_window(&why)], no: "Stay offline", yes: "Go online" };
    Ok(own::question(window, asked)?.then_some(open))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::FromWindow;
    use crate::ui::window::tests::window;

    #[test]
    fn a_new_profile_takes_the_bridges_of_the_others_once() {
        let dir = tempfile::tempdir().unwrap();
        let known = || Some(b"obfs4 192.0.2.1:1 x".to_vec());
        let default = KeyStore::new(dir.path());
        assert!(!use_bridges(&default, known()).unwrap(), "that is where they are from");
        let work = KeyStore::new(profiles::make(&dir.path().join("home"), "work").unwrap());
        assert!(!use_bridges(&work, None).unwrap());
        assert!(use_bridges(&work, known()).unwrap());
        assert!(!use_bridges(&work, Some(vec![])).unwrap(), "what is there stays");
        assert_eq!(std::fs::read(work.home.join(bridges::FILE)).ok(), known());
    }

    #[test]
    fn beside_another_profile_you_are_online_only_with_a_yes() {
        let dir = tempfile::tempdir().unwrap();
        let work = profiles::path(dir.path(), "work").unwrap();
        for home in [dir.path(), &work] {
            make_private_dir(home).unwrap();
            std::fs::write(home.join("identity.key"), b"").unwrap();
        }
        let store = KeyStore::new(dir.path());
        let (mut glass, seen, happens) = window((960, 640));
        assert!(go_online_in(&mut glass, &store).unwrap().is_some() && seen.picture().is_none(), "nobody is there to ask about");
        let _open = Open::tell(&work).unwrap();
        happens.try_send(FromWindow::Closed).unwrap();
        assert!(go_online_in(&mut glass, &store).unwrap().is_none());
        assert!(crate::ui::tests::words(&seen.picture().unwrap()).contains("'work'"));
    }
    #[test]
    fn each_of_the_others_says_for_itself_whether_chatty_looks_for_spy_tools() {
        use crate::surface::{Pointer, Shape, ToWindow};
        let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let default = dir.path().join("x");
        for name in ["home", "work", "zoo"] {
            let home = profiles::make(&default, name).unwrap();
            std::fs::write(home.join("identity.key"), b"").unwrap();
        }
        std::fs::write(profiles::path(&default, "work").unwrap().join(NOT_WATCHING), b"").unwrap();
        let (mut glass, seen, happens) = window((960, 640));
        let asked: Mutex<Vec<(String, bool, bool)>> = Mutex::default();
        let taken = std::thread::scope(|scope| {
            // Someone who skips each of them.
            scope.spawn(|| {
                let since = std::time::Instant::now();
                let mut done = 0;
                while asked.lock().unwrap().len() < 3 {
                    assert!(since.elapsed() < std::time::Duration::from_secs(20), "not all were asked for");
                    let new = seen.sent.lock().unwrap().split_off(done);
                    seen.sent.lock().unwrap().extend(new.iter().cloned());
                    done += new.len();
                    for what in new {
                        let picture = match what {
                            ToWindow::Show(picture) => picture,
                            ToWindow::Wipe => {
                                happens.blocking_send(FromWindow::Wiped).unwrap();
                                continue;
                            }
                            _ => continue,
                        };
                        happens.blocking_send(FromWindow::Shown(picture.number)).unwrap();
                        let page = crate::ui::tests::words(&picture);
                        let name = page.lines().next().unwrap().replace("Open your profile ", "");
                        if asked.lock().unwrap().iter().any(|(before, ..)| *before == name) {
                            continue;
                        }
                        asked.lock().unwrap().push((name, page.contains("Look first"), crate::integrity::watching_others()));
                        let skip = picture.shapes.iter().find_map(|shape| match shape {
                            Shape::Text { x, y, text, .. } if **text == "Skip" => Some((*x, *y)),
                            _ => None,
                        });
                        let (x, y) = skip.unwrap();
                        for what in [Pointer::Pressed, Pointer::Released] {
                            happens.blocking_send(FromWindow::Pointer { what, x, y }).unwrap();
                        }
                    }
                    std::thread::yield_now();
                }
            });
            meet_others_in(&mut glass, &KeyStore::new(profiles::path(&default, "new").unwrap())).unwrap()
        });
        assert_eq!(taken, Some(vec![]));
        let mut asked = asked.into_inner().unwrap();
        asked.sort();
        assert_eq!(asked, [("home".into(), false, true), ("work".into(), true, false), ("zoo".into(), false, true)]);
        assert!(!crate::integrity::watching_others() && !off_by_note(), "the new one has Chatty Guard off");
        crate::integrity::watch_others(true);
    }

    #[test]
    fn what_the_move_came_to_is_said_once_in_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        MOVED.lock().unwrap().push("Your profile 'work' stays".into());
        let says = || super::super::run::window_hello(&store).iter().any(|line| line == "Your profile 'work' stays");
        assert!(says() && !says());
    }
}
