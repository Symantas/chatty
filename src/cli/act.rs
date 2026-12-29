// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the buttons of Chatty's own window do ([`Act`]). Each goes through the same checks as the command that a terminal
//! has for it, in `shell` and in your store, and what changes your store asks for your passphrase.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::app::{Act, Away, Came, ChatList, Choice, Compare, Guard, Settings};
use crate::bridges::{self, Bridges};
use crate::chats::Conversation;
use crate::crypto::{DeviceKey, PublicIdentity};
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Protection};
use crate::layers::{self, Layer, Shown, State};
use crate::screen::{chat_key, notice};
use crate::vault::RecoveryCode;
use crate::{profiles, words};

use super::*;

/// What a window's button needs of the launcher: this process may start no program.
pub trait Launches: Send + Sync {
    /// Do the system's part of turning Chatty Guard on or off. True: Chatty starts again for it.
    fn guard(&self, on: bool) -> std::result::Result<bool, String>;
    /// Open another Chatty with the profile called `name`. `new`: make it first.
    fn open_profile(&self, name: &str, new: bool) -> std::result::Result<(), String>;
}

/// A recovery code that you were shown and have not typed back yet. Until then nothing uses the secret behind it, and
/// however this goes away, the secret does too. (Your store keeps one that your key is tied to by then.)
pub(super) struct PendingCode {
    store: Arc<KeyStore>,
    device: DeviceKey,
    code: RecoveryCode,
    typed: Typed,
}

impl Drop for PendingCode {
    fn drop(&mut self) {
        self.typed = Typed::default(); // (what follows can take a moment)
        self.store.discard_device(&self.device);
    }
}

type Outcome = std::result::Result<Came, KeyStoreError>;

fn refused(why: &str) -> Came {
    Came::Refused(sentence(why))
}

/// `text` with a capital at its start and a full stop at its end.
fn sentence(text: &str) -> String {
    let mut chars = text.trim().chars();
    let Some(first) = chars.next() else { return String::new() };
    let mut text: String = first.to_uppercase().chain(chars).collect();
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

impl Changed {
    /// What to answer if it is not done.
    fn or_refused(self) -> std::result::Result<(), Came> {
        Err(match self {
            Changed::Done => return Ok(()),
            Changed::Refused(why) => refused(&why),
            Changed::NotTyped => Came::Refused(String::new()),
            Changed::CannotAsk => refused("Chatty can't ask for your passphrase now, so nothing was changed"),
        })
    }

    fn or(self, done: impl FnOnce() -> Came) -> Came {
        self.or_refused().map_or_else(|refused| refused, |()| done())
    }
}

/// Do what takes a while, or asks the keyring or the launcher, beside the chat.
async fn aside<T: Send + 'static>(
    work: impl FnOnce() -> std::result::Result<T, String> + Send + 'static,
) -> std::result::Result<T, String> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| Err("Chatty could not do that".into()))
}

/// The answer to what gave an answer, or a reason why not.
fn told(result: std::result::Result<Came, String>) -> Came {
    result.unwrap_or_else(|why| refused(&why))
}

impl ChatShell {
    /// Do what a button asks for.
    pub async fn act(&self, act: Act) -> Came {
        // Fail closed, as with a command: your store is read first, so nothing was sent or changed.
        self.do_act(act).await.unwrap_or_else(|e| refused(&format!("Chatty can't use your contact list: {e}")))
    }

    async fn do_act(&self, act: Act) -> Outcome {
        Ok(match act {
            Act::Write(_) => refused("this message is gone"), // (see `write`)
            Act::Check(code) => self.check(&code).await?,
            Act::Add(code) => self.add_friend(&code).await?,
            Act::Readdress { code, had } => self.readdress(&code, had).await?,
            Act::Numbers(name) => match self.store().contact(&name)? {
                None => refused(&format!("you have no contact called {name}")),
                Some(key) => Came::Compare(self.compare(name, key, None)?),
            },
            Act::Remove(name) => match self.store().contact(&name)? {
                None => refused(&format!("you have no contact called {name}")),
                Some(key) => self.remove_known(&name, key).await?.or(|| Came::Said(sentence(&removed(&name)))),
            },
            Act::NewGroup { name, members } => self.group(&name, &members).await?,
            Act::GroupAdd { group, member } => self.grow_group(&group, &member).await?.or(|| Came::Done),
            Act::Reach(on) => told(self.be_reached(on).await.map(|said| Came::Said(sentence(&said)))),
            Act::Look => {
                let store = self.state.store.clone();
                told(aside(move || settings(&store).map_err(|e| e.to_string())).await.map(|settings| Came::Settings(Box::new(settings))))
            }
            Act::Choose(choice) => self.choose(choice).await?,
            Act::Passphrase(typed, new) => self.passphrase(typed, new).await?,
            Act::NewCode(typed) => self.new_code(typed).await?,
            Act::CodeWritten(typed) => self.code_written(&typed).await,
            Act::CodeDropped => {
                self.drop_code().await;
                Came::Done
            }
            Act::Bridges(text) => self.set_bridges(&text).await?,
            Act::Guard(on) => self.guard(on).await?,
            Act::OpenProfile(name) => self.open_profile(name, false).await,
            Act::NewProfile(name) => self.open_profile(name, true).await,
        })
    }

    // --- talking and friends --------------------------------------------------------

    /// Send the message with this number, which the screen keeps, to the chat `to`: after those before it. It is known what
    /// came of it once it is sent, or can't be.
    pub(super) async fn write(&self, number: u32, to: Conversation) -> Came {
        let heard = {
            let _turn = self.turn.lock().await;
            if !self.screen.ready(number).await {
                return Came::Done; // there is none any more
            }
            // (as it is now in your store: a contact may be removed since, and a group have others in it)
            match self.state.find(to.name(), to.group().is_some()) {
                Ok(Some(to)) => self.send_kept(&to, number).await,
                Ok(None) => return refused(&format!("not sent: {to} is gone")),
                Err(e) => return refused(&format!("not sent: Chatty can't use your contact list: {e}")),
            }
        };
        match heard.await.ok().flatten() {
            Some(Ok(line)) => Came::Sent(line),
            Some(Err(why)) => refused(&why),
            None => Came::Done,
        }
    }

    fn compare(&self, name: String, key: PublicIdentity, code: Option<String>) -> std::result::Result<Compare, KeyStoreError> {
        Ok(Compare { name, theirs: key.fingerprint(), yours: self.store().public_key()?.fingerprint(), code })
    }

    /// The invite in `code`, and what it is to you; else why it can't be used.
    fn read_code(&self, code: &str) -> std::result::Result<std::result::Result<(Invite, Invited), Came>, KeyStoreError> {
        let invite = match Invite::decode(code) {
            Ok(invite) => invite,
            Err(e) => return Ok(Err(refused(&e.to_string()))),
        };
        let name = &invite.username;
        let invited = self.invited(&invite)?;
        let own = self.store().snapshot()?;
        let twice = own.inboxes.iter().find(|(other, inbox)| *other != name && inbox.same_inbox(&invite.inbox));
        Ok(Err(refused(&match (&invited, twice) {
            (Invited::Yourself, _) => "that is your own code. Send it to your friend, and paste theirs here".into(),
            (Invited::OtherKey, _) => {
                format!("you have another {name} already, with a different key. If this one is right, remove the old one first")
            }
            _ if own.direct.as_ref().is_some_and(|own| own.same_inbox(&invite.inbox)) => {
                format!("the address in this code is your own. Ask {name} for their code again, and check it with them on a call")
            }
            (_, Some((other, _))) => format!(
                "the address in this code is the one you have for {other}, so one of the two is wrong. Check with both on a call. \
                 If it is {name}'s, remove {other} first"
            ),
            _ => return Ok(Ok((invite, invited))),
        })))
    }

    async fn check(&self, code: &str) -> Outcome {
        match self.read_code(code)? {
            Err(refused) => Ok(refused),
            Ok((invite, Invited::New)) => Ok(Came::Compare(self.compare(invite.username, invite.key, Some(code.to_owned()))?)),
            Ok((invite, _)) => self.known_code(&invite, code).await,
        }
    }

    /// The code of a friend you have: their address is saved if you had none, and one that changed is asked about.
    async fn known_code(&self, invite: &Invite, code: &str) -> Outcome {
        let name = &invite.username;
        if replaces(self.store(), invite)? {
            return Ok(Came::Address {
                name: name.clone(),
                had: self.address_of(name)?,
                new: address_ends(&invite.inbox),
                code: code.to_owned(),
            });
        }
        if self.store().snapshot()?.clients.contains_key(name) {
            return Ok(Came::Done);
        }
        // (one that came meanwhile, from another Chatty of yours, is not replaced)
        let theirs = invite.inbox.clone();
        let changed = self.save_address(invite, move |now| now.is_none_or(|now| *now == theirs)).await?;
        Ok(changed.or(|| Came::Said(sentence(&self.address_saved(name)))))
    }

    /// The ends of the address that you have for a contact. Empty: none.
    fn address_of(&self, name: &str) -> std::result::Result<String, KeyStoreError> {
        Ok(self.store().inbox(name)?.as_ref().map(address_ends).unwrap_or_default())
    }

    async fn readdress(&self, code: &str, had: String) -> Outcome {
        let invite = match self.read_code(code)? {
            Err(refused) => return Ok(refused),
            Ok((_, Invited::New)) => return Ok(refused("this code is from nobody you have as a contact any more. Look at it again")),
            Ok((invite, _)) => invite,
        };
        // Only instead of the one that you were shown.
        let still = move |now: Option<&crate::keystore::Relay>| now.map(address_ends).unwrap_or_default() == had;
        let changed = self.save_address(&invite, still).await?;
        Ok(changed.or(|| Came::Said(sentence(&self.address_saved(&invite.username)))))
    }

    async fn add_friend(&self, code: &str) -> Outcome {
        let invite = match self.read_code(code)? {
            Err(refused) => return Ok(refused),
            Ok((invite, Invited::New)) => invite,
            Ok((invite, _)) => return self.known_code(&invite, code).await, // added meanwhile
        };
        let name = &invite.username;
        if let Err(refused) = self.add_compared(&invite).await?.or_refused() {
            return Ok(refused);
        }
        Ok(self.talk_to(Conversation::Direct(name.clone()), &self.address_saved(name)))
    }

    /// Talk to `conversation` from now on, which was just made, and say this there.
    fn talk_to(&self, conversation: Conversation, say: &str) -> Came {
        self.screen.show(notice(say).in_chat(chat_key(conversation.name(), conversation.group().is_some()), false));
        self.state.open(Some(conversation));
        self.current().map_or(Came::Done, Came::Talk)
    }

    async fn group(&self, name: &str, members: &[String]) -> Outcome {
        if members.is_empty() {
            return Ok(refused("choose who is in the group"));
        }
        if let Err(refused) = self.make_group(name, members).await?.or_refused() {
            return Ok(refused);
        }
        let Ok(group) = Conversation::group_chat(name, members.to_vec()) else { return Ok(Came::Done) };
        let say = "each of them should make the same group, or your messages show as (unconfirmed) to them";
        Ok(self.talk_to(group, say))
    }

    // --- settings -------------------------------------------------------------------

    async fn choose(&self, choice: Choice) -> Outcome {
        let minutes = |minutes: u32| if minutes == 1 { "a minute".to_owned() } else { format!("{minutes} minutes") };
        let what = match choice {
            Choice::LockAfter(most) | Choice::ClearAfter(most) if most > Protection::MOST_MINUTES => {
                return Ok(refused("that is too long: a week is the most"));
            }
            Choice::Away(Away::Hide) => "to hide your chats while another window is in front".to_owned(),
            Choice::Away(Away::Lock) => "to have Chatty lock as soon as another window is in front".to_owned(),
            Choice::Away(Away::Stay) => "to leave your chats uncovered while another window is in front".to_owned(),
            Choice::LockAfter(0) => "to have Chatty lock only when you lock it".to_owned(),
            Choice::LockAfter(after) => format!("to have Chatty lock after {}", minutes(after)),
            Choice::ClearAfter(0) => "to keep messages until Chatty locks".to_owned(),
            Choice::ClearAfter(after) => format!("to have messages go {} after you read them", minutes(after)),
        };
        let change = move |store: &KeyStore| {
            store.change_protection(|chosen| match choice {
                Choice::Away(away) => (chosen.cover, chosen.lock_away) = (away != Away::Stay, away == Away::Lock),
                Choice::LockAfter(minutes) => chosen.lock_after = minutes,
                Choice::ClearAfter(minutes) => chosen.clear_after = minutes,
            })
        };
        Ok(self.change(&format!("Your passphrase, {what}."), Arc::new(change)).await?.or(|| Came::Done))
    }

    async fn passphrase(&self, typed: Typed, new: Zeroizing<String>) -> Outcome {
        if new.len() > MAX_SECRET_BYTES {
            return Ok(refused(&format!("that is too long: at most {MAX_SECRET_BYTES} bytes")));
        }
        if let Some(weakness) = words::weakness(&new, &self.store().username()?) {
            return Ok(refused(&weakness));
        }
        let (stores, me) = (self.stores.clone(), self.store().public_key()?);
        let changed = aside(move || {
            open_own(&stores(), &typed, &me)?;
            // (in a store that is not unlocked: this needs the passphrase only)
            stores().change_passphrase(typed.text.as_bytes(), new.as_bytes()).map_err(|e| e.to_string())
        });
        const CHANGED: &str =
            "Your passphrase is changed. Copies of your Chatty folder made before now, such as a backup, still open with the old one.";
        Ok(told(changed.await.map(|()| Came::Said(CHANGED.into()))))
    }

    async fn new_code(&self, typed: Typed) -> Outcome {
        self.drop_code().await;
        let locked = self.locked.load(Ordering::SeqCst);
        let (stores, me) = (self.stores.clone(), self.store().public_key()?);
        let made = aside(move || {
            let store = stores();
            if !store.can_tie() {
                return Err("this computer has no keyring to tie your key to, so there is no recovery code".into());
            }
            open_own(&stores(), &typed, &me)?;
            let (device, code) = store.new_device().map_err(|e| e.to_string())?;
            Ok(PendingCode { store, device, code, typed })
        });
        let pending = match made.await {
            Ok(pending) => pending,
            Err(why) => return Ok(refused(&why)),
        };
        let text = pending.code.text();
        *self.code.lock().unwrap() = Some(pending);
        if self.locked.load(Ordering::SeqCst) != locked {
            self.drop_code().await; // Chatty locked meanwhile: nobody writes it down
            return Ok(Came::Refused(String::new()));
        }
        Ok(Came::Code(text))
    }

    async fn code_written(&self, typed: &str) -> Came {
        let pending = {
            let mut code = self.code.lock().unwrap();
            let Some(shown) = &*code else { return refused("this code is gone, and nothing was changed. Make a new one") };
            match RecoveryCode::parse(typed) {
                Err(e) => return refused(&e),
                Ok(typed) if typed != shown.code => return refused("that is another code than the one shown"),
                Ok(_) => code.take(),
            }
        };
        let tied = aside(move || {
            let Some(pending) = pending else { return Ok(()) };
            pending.store.tie(pending.typed.text.as_bytes(), &pending.device).map_err(|e| e.to_string())
        });
        const TIED: &str = "Your recovery code counts from now on. Any that you had before opens nothing any more.";
        told(tied.await.map(|()| Came::Said(TIED.into())))
    }

    /// Forget a code that was not typed back, and its secret.
    pub(super) async fn drop_code(&self) {
        let pending = self.code.lock().unwrap().take();
        if let Some(pending) = pending {
            let _ = aside(move || {
                drop(pending);
                Ok(())
            })
            .await;
        }
    }

    /// Chatty has locked: a code on the screen goes at once, and its secret as soon as the keyring lets go of it.
    pub(super) fn lock(&self) {
        self.locked.fetch_add(1, Ordering::SeqCst);
        let pending = self.code.lock().unwrap().take();
        if let Some(mut pending) = pending {
            pending.typed = Typed::default();
            drop(tokio::task::spawn_blocking(move || drop(pending)));
        }
    }

    async fn set_bridges(&self, text: &str) -> Outcome {
        let bridges = match text.trim() {
            "" => None,
            text => match Bridges::parse(text) {
                Ok(bridges) => Some(bridges.text()),
                Err(why) => return Ok(refused(&why)),
            },
        };
        if bridges == self.store().bridges()? {
            return Ok(Came::Done);
        }
        let why = if bridges.is_some() { "to reach Tor through these bridges" } else { "to reach Tor without bridges" };
        let kept = Arc::new(Mutex::new(Vec::new()));
        let (moved, some) = (kept.clone(), bridges.is_some());
        let change = move |store: &KeyStore| match &bridges {
            Some(text) => store.set_bridges(Some(text)),
            // (nothing is moved before your passphrase is there: this says that it is needed)
            None if !store.has_private_key() => store.set_bridges(None),
            None => {
                *moved.lock().unwrap() = bridges::forget(store).map_err(KeyStoreError::refused)?;
                Ok(())
            }
        };
        if let Err(refused) = self.change(&format!("Your passphrase, {why}."), Arc::new(change)).await?.or_refused() {
            return Ok(refused);
        }
        let mut said =
            format!("Chatty reaches Tor {} from its next start.", if some { "only through these bridges" } else { "without bridges" });
        for file in kept.lock().unwrap().iter() {
            said += &format!(" Your list is kept as {}, which Chatty does not use.", file.display());
        }
        if let Some(file) = bridges::named() {
            said += &format!(" But CHATTY_BRIDGES is set: as long as it is, the bridges in {} are used.", file.display());
        }
        Ok(Came::Said(said))
    }

    async fn guard(&self, on: bool) -> Outcome {
        let onoff = if on { "on" } else { "off" };
        // Known before you are asked for anything, and before anything is changed.
        let Some(launches) = self.launches.clone() else { return Ok(refused(&format!("this Chatty can't turn Chatty Guard {onoff}"))) };
        let change = move |store: &KeyStore| {
            if on {
                return turn_on(store);
            }
            // (always written, even if it is so already: turning it off always takes your passphrase)
            store.set_watch(false)?;
            store.set_devices(false)?;
            store.change_protection(|chosen| chosen.agreed = Some(false))
        };
        let changed = self.change(&format!("Your passphrase, to turn Chatty Guard {onoff}."), Arc::new(change)).await?;
        if let Err(refused) = changed.or_refused() {
            return Ok(refused);
        }
        let (follow, store) = (self.follow_guard, self.state.store.clone());
        let done = aside(move || {
            follow(&store);
            launches.guard(on)
        });
        Ok(match done.await {
            Ok(true) => {
                // The launcher ends this process in a moment: what you wrote and read goes now.
                let why = "Chatty starts again now.";
                if self.screen.lock(why) {
                    Came::Done
                } else {
                    Came::Said(why.into())
                }
            }
            Ok(false) => Came::Done,
            // Your choice is saved, and what needs no administrator follows it.
            Err(why) => Came::Said(format!("Not all of Chatty Guard is {onoff}. {}", sentence(&why))),
        })
    }

    async fn open_profile(&self, name: String, new: bool) -> Came {
        let home = &self.store().home;
        if name == profiles::DEFAULT && new {
            return refused("that name is taken by your first profile");
        }
        if name != profiles::DEFAULT {
            if let Err(why) = profiles::check_name(&name) {
                return refused(&why);
            }
        }
        if name == profiles::name_of(home) {
            return refused("that profile is open already");
        }
        if new && others(home).contains(&name) {
            return refused(&format!("you have a profile called {name} already"));
        }
        let Some(launches) = self.launches.clone() else { return refused("this Chatty can't open another profile") };
        told(aside(move || launches.open_profile(&name, new)).await.map(|()| Came::Done))
    }
}

/// The other profiles that are set up, as far as this process may see them.
fn others(home: &std::path::Path) -> Vec<String> {
    profiles::others(home).unwrap_or_default().iter().map(|home| profiles::name_of(home)).collect()
}

fn settings(store: &KeyStore) -> std::result::Result<Settings, KeyStoreError> {
    let tied = store.is_tied()?;
    Ok(Settings {
        guard: guard_of(store.protection()?.agreed, &layers::all(store, Shown::Window)),
        recovery: (tied || store.can_tie()).then_some(tied),
        bridges: store.bridges()?.unwrap_or_default(),
        profile: profiles::name_of(&store.home),
        others: others(&store.home),
    })
}

/// Layers that are no part of Chatty Guard: each has a setting of its own, or is a matter of what this computer has.
const APART: [&str; 6] =
    ["key tied to this computer", "rollback protection", "cover", "lock when away", "clearing what you read", "Chatty's own Tor"];

/// What to say of Chatty Guard. `agreed`: your answer, in your signed store. It is never on while any layer of it that
/// this computer can run is missing, also one of those that are always meant to be on.
fn guard_of(agreed: Option<bool>, layers: &[Layer]) -> Guard {
    let its = || layers.iter().filter(|layer| !APART.contains(&layer.name));
    let missing: Vec<String> = its().filter(|layer| matches!(layer.state, State::Missing(_))).map(|layer| layer.name.to_owned()).collect();
    match agreed {
        Some(false) => Guard::Off,
        // (an older Chatty turned it on without writing your answer down)
        None if !missing.is_empty() => Guard::Off,
        _ if !missing.is_empty() => Guard::Partly(missing),
        _ => {
            let not_here: Vec<&str> = its().filter(|layer| matches!(layer.state, State::NotHere(_))).map(|layer| layer.name).collect();
            let lacks = match &not_here[..] {
                [] => None,
                ["kernel guard"] if cfg!(windows) => Some("The kernel layer is not available on Windows.".to_owned()),
                names => Some(format!("This computer can't run: {}.", names.join(", "))),
            };
            // (a sandbox is all that can be on in part)
            let weaker = its().any(|layer| matches!(layer.state, State::Partly(_)));
            let weaker = weaker.then(|| "The sandbox is on, but weaker for the part with your keys than on Linux.".to_owned());
            let all: Vec<String> = lacks.into_iter().chain(weaker).collect();
            Guard::On((!all.is_empty()).then(|| all.join(" ")))
        }
    }
}

/// Look at other programs and at devices, or do not, as your store says since you changed it.
pub(super) fn follow_guard(store: &KeyStore) {
    let (Ok(watch), Ok(devices)) = (store.watch(), store.devices()) else { return };
    if watch {
        look_from_now_on(store);
    }
    crate::integrity::watch_others(watch);
    crate::hardware::watch(devices);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chatty_guard_is_on_only_if_all_of_it_that_can_run_here_does() {
        let layers = |kernel: State, spy: State, sandbox: State| {
            vec![
                Layer { name: "locked program", state: State::On },
                Layer { name: "kernel guard", state: kernel },
                Layer { name: "look for spy tools", state: spy },
                Layer { name: "sandbox", state: sandbox },
                Layer { name: "cover", state: State::Missing("you turned it off".into()) },
            ]
        };
        let missing = || State::Missing("why".into());
        let all = layers(State::On, State::On, State::On);
        assert_eq!(guard_of(Some(true), &all), Guard::On(None), "the cover is a setting of its own");
        assert_eq!((guard_of(None, &all), guard_of(Some(false), &all)), (Guard::On(None), Guard::Off));
        for (some, what) in [
            (layers(missing(), State::On, State::On), "kernel guard"),
            (layers(State::On, missing(), State::On), "look for spy tools"),
            (layers(State::On, State::On, missing()), "sandbox"),
        ] {
            assert_eq!(guard_of(Some(true), &some), Guard::Partly(vec![what.into()]));
            assert_eq!((guard_of(None, &some), guard_of(Some(false), &some)), (Guard::Off, Guard::Off));
        }
        let no_kernel = guard_of(Some(true), &layers(State::NotHere("no".into()), State::On, State::On));
        assert!(matches!(no_kernel, Guard::On(Some(why)) if why.contains("kernel")));
        let partly = guard_of(Some(true), &layers(State::NotHere("no".into()), State::On, State::Partly("one part can more".into())));
        assert!(matches!(partly, Guard::On(Some(why)) if why.contains("sandbox is on") && !why.contains("run: kernel guard, sandbox")));
    }

    #[test]
    fn what_is_said_is_a_sentence() {
        for (text, said) in [("line 2: no", "Line 2: no."), ("Is it?", "Is it?"), ("šarūnas left. ", "Šarūnas left."), ("", "")] {
            assert_eq!(sentence(text), said);
        }
    }
}
