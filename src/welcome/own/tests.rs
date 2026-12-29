// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use std::sync::Mutex;
use std::time::Duration;

use super::*;
use crate::crypto::Identity;
use crate::invite::Invite;
use crate::keystore::Relay;
use crate::surface::{Shape, ToWindow};
use crate::ui::tests::words as text_of;
use crate::ui::window::tests::{window, Seen};
use crate::ui::Kind;

const CODE: &str = "7K2M-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG";
const PASS: &str = "correct horse battery";

/// A host that remembers, and answers as told.
struct Stub {
    made: Mutex<Vec<(Option<(String, String)>, Allowed)>>,
    /// What each try to make the keys leads to: whether there is an address, and what went wrong.
    makes: Mutex<Vec<Result<(bool, Vec<Trouble>), Trouble>>>,
    recovery: bool,
    without: Mutex<bool>,
    guard: Mutex<Guard>,
    enabled: Mutex<Vec<Result<bool, Trouble>>>,
    is_made: Mutex<bool>,
    recovers: Recovers,
    recovered: Mutex<Vec<bool>>,
    alt_gr: Mutex<String>,
    looks: Option<Looks>,
}

impl Default for Stub {
    fn default() -> Stub {
        Stub {
            made: Mutex::default(),
            makes: Mutex::default(),
            recovery: false,
            without: Mutex::default(),
            guard: Mutex::new(Guard::Off),
            enabled: Mutex::default(),
            is_made: Mutex::default(),
            recovers: Recovers::NoFolder("C:\\Users\\alice\\.chatty".into()),
            recovered: Mutex::default(),
            alt_gr: Mutex::default(),
            looks: None,
        }
    }
}

impl Host for Stub {
    fn name(&self, typed: &str) -> Result<String, String> {
        if typed.is_empty() {
            return Err("Use letters.".into());
        }
        Ok(typed.to_lowercase())
    }
    fn recovery(&self) -> Option<Zeroizing<String>> {
        self.recovery.then(|| Zeroizing::new(CODE.to_owned()))
    }
    fn written(&self, typed: &str) -> Result<(), Trouble> {
        if typed == CODE {
            Ok(())
        } else {
            Err("That is another code.".into())
        }
    }
    fn without_recovery(&self) {
        *self.without.lock().unwrap() = true;
    }
    fn make(
        &self,
        you: Option<(String, Zeroizing<String>)>,
        allowed: Allowed,
        doing: &dyn Fn(&str),
    ) -> Result<(Option<Me>, Vec<Trouble>), Trouble> {
        doing("Making your address on Tor");
        self.made.lock().unwrap().push((you.map(|(name, pass)| (name, pass.to_string())), allowed));
        let mut makes = self.makes.lock().unwrap();
        let (address, troubles) = if makes.is_empty() { (true, vec![]) } else { makes.remove(0)? };
        *self.is_made.lock().unwrap() = true;
        let me = address.then(|| Me { key: *Identity::generate().public(), code: String::new() });
        Ok((me, troubles))
    }
    fn check(&self, _: &Invite) -> Result<Option<Relay>, Trouble> {
        unreachable!("friends are added in the chat")
    }
    fn add(&self, _: &Invite, _: Option<&Relay>) -> Result<(), Trouble> {
        unreachable!("friends are added in the chat")
    }
    fn copy(&self, _: &str) -> bool {
        unreachable!("friends are added in the chat")
    }
    fn unlock(&self, passphrase: Typed) -> Result<(), Trouble> {
        *self.alt_gr.lock().unwrap() = passphrase.alt_gr.to_string();
        if *passphrase.text == PASS {
            Ok(())
        } else {
            Err("Wrong passphrase.".into())
        }
    }
}

impl Own for Stub {
    fn guard(&self) -> Guard {
        self.guard.lock().unwrap().clone()
    }
    fn takes(&self) -> Takes {
        Takes { permission: true, kernel: true }
    }
    fn enable(&self) -> Result<bool, Trouble> {
        let done = self.enabled.lock().unwrap().remove(0);
        *self.guard.lock().unwrap() = if done.is_ok() { Guard::On(None) } else { Guard::Partly(vec!["its locked program".into()]) };
        done
    }
    fn allowed(&self) -> Allowed {
        let on = self.guard() != Guard::Off;
        Allowed { install: true, watch: on }
    }
    fn is_made(&self) -> bool {
        *self.is_made.lock().unwrap()
    }
    fn recovers(&self) -> Result<Recovers, Trouble> {
        Ok(self.recovers.clone())
    }
    fn recover(&self, code: &str, passphrase: Typed, untie: bool) -> Result<(), Trouble> {
        self.written(code)?;
        self.unlock(passphrase)?;
        self.recovered.lock().unwrap().push(untie);
        Ok(())
    }
    fn looks(&self) -> Option<Looks> {
        self.looks.clone()
    }
    fn profile(&self) -> Option<String> {
        Some("work".into())
    }
}

/// Someone at a window of this size.
struct Someone {
    pages: Pages,
    host: Arc<Stub>,
    size: (u16, u16),
    picture: Picture,
}

impl Someone {
    fn at(host: Stub, page: Page) -> Someone {
        let host = Arc::new(host);
        let mut pages = Pages::new(Some(host.clone()), page);
        pages.name.set("axis_brush");
        Someone { pages, host, size: (960, 640), picture: Picture::default() }.looking()
    }

    fn looking(mut self) -> Someone {
        self.look();
        self
    }

    /// What was asked of the host is done, the page is on the screen, and it is quiet.
    fn look(&mut self) -> String {
        while let Some(told) = &mut self.pages.told {
            let news = told.blocking_recv();
            self.pages.hear(news);
        }
        self.picture = self.pages.draw(self.size);
        self.pages.take(FromWindow::Shown(1));
        self.pages.early.later();
        text_of(&self.picture)
    }

    fn press(&mut self, code: KeyCode) -> String {
        self.pages.take(FromWindow::Key(KeyEvent::new(code, KeyModifiers::NONE)));
        self.look()
    }

    fn type_in(&mut self, text: &str) -> String {
        for c in text.chars() {
            self.pages.take(FromWindow::Typed(Zeroizing::new(c.to_string())));
        }
        self.look()
    }

    fn click(&mut self, name: &str) -> String {
        let spots = self.pages.hands.spots();
        let place = spots.iter().find(|spot| spot.name == name).unwrap_or_else(|| panic!("no {name} here")).seen;
        assert!(!place.is_empty(), "{name} can't be seen");
        let (x, y) = ((place.x + place.w / 2) as i16, (place.y + place.h / 2) as i16);
        for what in [Pointer::Moved, Pointer::Pressed, Pointer::Released] {
            self.pages.take(FromWindow::Pointer { what, x, y });
        }
        self.look()
    }

    fn names(&self) -> Vec<String> {
        self.pages.hands.spots().iter().map(|spot| spot.name.clone()).collect()
    }
}

/// Every page there is, with a passphrase typed where one can be.
fn all_pages() -> Vec<Someone> {
    let mut all = Vec::new();
    for page in [
        Page::First,
        Page::Guard,
        Page::Restarts,
        Page::Code,
        Page::CodeBack,
        Page::Making,
        Page::Unlock,
        Page::Recover,
        Page::NoFolder,
        Page::Look,
        Page::Untie,
        Page::Other,
        Page::Question,
        Page::Trouble,
    ] {
        let mut someone = Someone::at(Stub::default(), page);
        let pages = &mut someone.pages;
        pages.name.set("axis_brush");
        pages.shown = Zeroizing::new(CODE.into());
        pages.secret.set("hunter2 hunter2");
        pages.again.set("hunter2 hunter2");
        pages.folder = "C:\\Users\\alice\\.chatty".into();
        pages.other = "work".into();
        pages.asked = Some(risk());
        pages.code_helps = true;
        if matches!(page, Page::Unlock | Page::Recover | Page::Other | Page::Look) {
            pages.looks = Some(Arc::new(|| Ok(())));
        }
        if page == Page::Look {
            pages.said = "x64dbg.exe, process 4711. Close it, then look again.".into();
        }
        if matches!(page, Page::Making | Page::Trouble) {
            pages.troubles = vec!["Chatty could not get Tor from torproject.org: the connection was refused.".into()];
        }
        if matches!(page, Page::First | Page::Unlock | Page::Recover) {
            pages.said = "That is too easy to guess. Use at least four words that don't belong together.".into();
        }
        someone.look();
        all.push(someone);
    }
    all
}

fn risk() -> Asked {
    Asked {
        title: "Unlock your keys anyway?".into(),
        text: vec!["What started Chatty could read your passphrase and keys:".into(), "LD_PRELOAD is set.".into()],
        no: "Close Chatty",
        yes: "Go on",
    }
}

#[test]
fn from_the_first_start_to_the_chat() {
    let mut you = Someone::at(Stub { recovery: true, ..Stub::default() }, Page::First);
    let page = text_of(&you.picture);
    assert!(page.contains("Chatty Guard is off") && page.contains("also adds Chatty to your"), "{page}");
    you.pages.name.clear();
    you.type_in("Alice");
    let page = you.press(KeyCode::Enter);
    assert!(page.contains("\nalice\n"), "you see the name as friends will: {page}");
    you.type_in(PASS);
    let page = you.press(KeyCode::Enter);
    assert!(!page.contains("second time"), "you have only just come there: {page}");
    let page = you.type_in(PASS);
    assert!(!page.contains("horse"), "{page}");
    let page = you.press(KeyCode::Enter);
    assert!(CODE.split('-').all(|group| page.contains(group)), "{page}");
    assert!(you.pages.secret.is_empty() && you.pages.again.is_empty());
    let page = you.click("I wrote it down");
    assert!(!page.contains("7K2M"), "it is typed from the paper: {page}");
    you.type_in("nonsense");
    assert!(you.click("Next").contains("another code"));
    assert!(you.click("Show it again").contains("7K2M"));
    you.click("I wrote it down");
    you.pages.take(FromWindow::Pasted(Zeroizing::new(format!("\n {CODE} \n"))));
    assert!(you.host.made.lock().unwrap().is_empty(), "nothing is made before");
    you.press(KeyCode::Enter);
    assert_eq!(you.pages.end, Some(End::Done));
    let made = you.host.made.lock().unwrap();
    assert_eq!(*made, [(Some(("alice".into(), PASS.into())), Allowed { install: true, watch: false })], "the Guard was not enabled");
    assert!(you.pages.shown.is_empty() && you.pages.you.is_none() && you.pages.code.is_empty() && you.pages.wipes);
}

#[test]
fn what_is_wrong_is_said_where_it_can_be_put_right() {
    let mut you = Someone::at(Stub::default(), Page::First);
    assert!(you.click("Start").contains("Choose a passphrase."));
    assert_eq!(you.pages.hands.focus(), Some(&Tap::Secret));
    you.type_in("password");
    assert!(you.press(KeyCode::Enter).contains("too easy to guess"));
    you.pages.secret.set(PASS);
    assert!(you.click("Start").contains("a second time"));
    you.type_in("something else");
    assert!(you.click("Start").contains("not the same"));
    assert!(you.pages.secret.is_empty() && you.pages.again.is_empty());
    you.pages.name.clear();
    assert!(you.click("Start").contains("Use letters."));
    assert_eq!(you.pages.hands.focus(), Some(&Tap::Name));
    // A name that would be another is shown before it is used.
    you.type_in("BOB");
    you.pages.secret.set(PASS);
    you.pages.again.set(PASS);
    assert!(you.click("Start").contains("will see the name bob"));
    assert!(you.host.made.lock().unwrap().is_empty());
    you.click("Start");
    assert_eq!(you.pages.end, Some(End::Done));
    // More than fits is refused whole.
    let mut you = Someone::at(Stub::default(), Page::Unlock);
    you.pages.take(FromWindow::Pasted(Zeroizing::new("x".repeat(MAX_SECRET_BYTES + 1))));
    assert!(you.look().contains("too long") && you.pages.secret.is_empty());
}

#[test]
fn chatty_guard_is_on_only_once_you_enable_it() {
    let enabled = vec![Err("Windows was told no.".into()), Ok(true)];
    let mut you = Someone::at(Stub { enabled: Mutex::new(enabled), ..Stub::default() }, Page::First);
    you.pages.secret.set(PASS);
    let page = you.click("Enable");
    assert!(page.contains("spy tools") && page.contains("What stops working") && page.contains("restarts"), "{page}");
    assert!(you.pages.secret.is_empty(), "a passphrase does not wait behind another page");
    assert!(you.press(KeyCode::Enter).contains("Chatty Guard is off"), "Enter alone agrees to nothing");
    assert_eq!(you.host.enabled.lock().unwrap().len(), 2);
    you.click("Enable");
    let page = you.click("Enable");
    assert!(page.contains("partly on") && page.replace('\n', " ").contains("Windows was told"), "{page}");
    you.click("Try again");
    assert!(you.click("Enable").contains("Chatty restarts"));
    assert!(you.names().is_empty() && you.pages.end.is_none(), "it only waits for that");
}

#[test]
fn a_click_or_key_that_comes_early_agrees_to_nothing() {
    let mut you = Someone::at(Stub::default(), Page::First);
    you.click("Enable");
    you.pages.early = Question::asked();
    you.click("Enable");
    assert_eq!(you.pages.page, Page::Guard);
    you.pages.early = Question::asked();
    you.pages.take(FromWindow::Typed(Zeroizing::new(" ".into())));
    assert_eq!(you.pages.page, Page::Guard);
    // While the host is busy, and until the next page is there, there is nothing to press.
    let mut you = Someone::at(Stub::default(), Page::Unlock);
    you.type_in(PASS);
    you.pages.take(FromWindow::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
    assert!(you.pages.busy.is_some() && you.pages.hands.spots().is_empty());
    let page = text_of(&you.pages.draw((960, 640)));
    assert!(page.contains("Opening...") && you.names() == ["Passphrase"], "{page}");
}

#[test]
fn a_second_enter_while_your_keys_are_opened_starts_nothing() {
    let mut you = Someone::at(Stub::default(), Page::Unlock);
    you.type_in(PASS);
    let enter = || FromWindow::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    you.pages.take(enter());
    you.pages.draw((960, 640));
    // What is typed now is for nobody, and Enter opens nothing with it.
    you.pages.take(FromWindow::Typed(Zeroizing::new("more".into())));
    you.pages.take(FromWindow::Pasted(Zeroizing::new("more".into())));
    assert!(you.pages.secret.is_empty());
    you.pages.secret.set("more");
    you.pages.take(enter());
    assert_eq!(you.pages.secret.text(), "more", "it was not taken for another try");
    you.look();
    assert_eq!(you.pages.end, Some(End::Done));
}

#[test]
fn above_a_passphrase_it_says_if_chatty_has_not_looked_for_spy_tools() {
    let line = |page: &str| page.replace('\n', " ").contains("Chatty hasn't looked for spy tools.");
    let tool = Arc::new(Mutex::new(true));
    let runs = tool.clone();
    let looks: Looks = Arc::new(move || if *runs.lock().unwrap() { Err("x64dbg runs.".into()) } else { Ok(()) });
    let tied = Recovers::Tied { untie: false };
    let host = || Stub { looks: Some(looks.clone()), recovers: tied.clone(), ..Stub::default() };
    // It keeps nobody waiting: what you type goes into the field.
    let mut you = Someone::at(host(), Page::Unlock);
    assert!(line(&text_of(&you.picture)), "{}", text_of(&you.picture));
    assert_eq!(you.names(), ["Look first", "Passphrase", "Open"]);
    you.type_in(PASS);
    you.press(KeyCode::Enter);
    assert_eq!(you.pages.end, Some(End::Done));
    // A tool that is found comes before the field, and neither answer is lit.
    let mut you = Someone::at(host(), Page::Unlock);
    you.type_in("half of it");
    assert!(you.click("Look first").contains("x64dbg runs."));
    assert_eq!(you.names(), ["Look again", "Go on without"]);
    you.type_in(PASS);
    you.press(KeyCode::Enter);
    assert!(you.pages.page == Page::Look && you.pages.hands.focus().is_none() && you.pages.secret.is_empty());
    assert!(line(&you.click("Go on without")), "that it didn't look stays there");
    you.click("Look first");
    *tool.lock().unwrap() = false;
    let page = you.click("Look again");
    assert!(page.contains("found no spy tools") && !line(&page), "{page}");
    // What was typed stays if nothing is found.
    let mut you = Someone::at(host(), Page::Unlock);
    you.type_in(PASS);
    assert!(!line(&you.click("Look first")) && you.pages.secret.text() == PASS);
    // The same before a recovery code, and before another profile's passphrase.
    for from in [Page::Unlock, Page::First] {
        let mut you = Someone::at(host(), from);
        you.pages.code_helps = true;
        you.look();
        assert!(line(&you.click("I have a recovery code")) && you.pages.page == Page::Recover);
    }
    let (mut glass, seen, happens) = window((960, 640));
    happens.try_send(FromWindow::Closed).unwrap();
    assert_eq!(other(&mut glass, "work", Some(looks), Arc::new(|_| Ok(()))).unwrap(), Met::Left);
    assert!(line(&text_of(&seen.picture().unwrap())));
}

#[test]
fn trouble_on_the_way_can_be_tried_again() {
    let makes =
        vec![Ok((false, vec!["Chatty could not get Tor.".into()])), Err("Your disk is full.".into()), Ok((true, vec!["Note: x.".into()]))];
    let mut you = Someone::at(Stub { makes: Mutex::new(makes), ..Stub::default() }, Page::First);
    you.pages.secret.set(PASS);
    you.pages.again.set(PASS);
    assert!(you.click("Start").contains("could not get Tor"));
    assert_eq!(you.names(), ["Try again", "Close"], "without an address there is no chat");
    assert!(you.click("Try again").contains("disk is full"));
    you.click("Try again");
    assert_eq!(you.names(), ["Try again", "Go on"]);
    you.click("Go on");
    assert_eq!(you.pages.end, Some(End::Done));
    let made = you.host.made.lock().unwrap();
    assert!(made[0].0.is_some() && made[1].0.is_none() && made[2].0.is_none(), "your keys are made once");
    // Keys that could not be made at all: back to the first page.
    let mut you = Someone::at(Stub { makes: Mutex::new(vec![Err("No room.".into())]), ..Stub::default() }, Page::First);
    you.pages.secret.set(PASS);
    you.pages.again.set(PASS);
    assert!(you.click("Start").contains("No room.") && you.pages.page == Page::First);
}

#[test]
fn a_passphrase_opens_your_keys_and_a_recovery_code_helps_where_it_does_not() {
    let mut you = Someone::at(Stub { recovers: Recovers::Tied { untie: false }, ..Stub::default() }, Page::Unlock);
    let page = text_of(&you.picture);
    assert!(page.contains("Profile work. Chatty Guard is off."), "{page}");
    assert_eq!(you.names(), ["Passphrase", "Open"]);
    you.press(KeyCode::Enter);
    assert!(you.pages.busy.is_none(), "nothing was typed");
    you.type_in("wrong one");
    assert!(you.press(KeyCode::Enter).contains("Wrong passphrase."));
    you.click("I have a recovery code");
    you.type_in("not it");
    you.press(KeyCode::Tab);
    you.type_in(PASS);
    assert!(you.click("Open").contains("another code") && you.pages.end.is_none());
    you.pages.code.set(CODE);
    you.type_in(PASS);
    you.click("Open");
    assert_eq!((you.pages.end, &*you.host.recovered.lock().unwrap()), (Some(End::Done), &vec![false]));
    assert!(you.pages.wipes && you.pages.code.is_empty() && you.pages.secret.is_empty());
}

#[test]
fn while_your_passphrase_is_checked_no_other_begins() {
    let mut you = Someone::at(Stub::default(), Page::Unlock);
    you.look();
    you.type_in("wrong");
    let (goes_on, waits) = std::sync::mpsc::channel::<()>();
    you.pages.have("Opening", move |_| {
        let _ = waits.recv();
        Told::Unlocked(Err("no".into()))
    });
    let mut state = you.pages.told.take(); // (`look` would wait for it)
    you.look();
    for what in [FromWindow::Typed("more".to_owned().into()), FromWindow::Pasted("more".to_owned().into())] {
        you.pages.take(what);
    }
    you.pages.take(FromWindow::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
    assert!(you.pages.told.is_none() && you.pages.secret.text() == "wrong");
    goes_on.send(()).unwrap();
    assert!(matches!(state.as_mut().unwrap().blocking_recv(), Some(Told::Unlocked(Err(_)))));
}

#[test]
fn a_recovery_code_needs_your_old_folder_and_a_yes_where_there_is_no_keyring() {
    let mut you = Someone::at(Stub::default(), Page::First);
    assert!(you.click("I have a recovery code").contains("C:\\Users\\alice\\.chatty"));
    assert!(you.click("Back").contains("Set up Chatty"));
    let untie = Stub { recovers: Recovers::Tied { untie: true }, is_made: Mutex::new(true), ..Stub::default() };
    let mut you = Someone::at(untie, Page::First);
    assert!(you.click("I have a recovery code").contains("passphrase alone"));
    assert!(you.press(KeyCode::Enter).contains("Chatty is locked"), "Enter goes back");
    you.pages.go(Page::First);
    you.look();
    you.click("I have a recovery code");
    you.click("Go on");
    you.type_in(CODE);
    you.press(KeyCode::Tab);
    you.type_in(PASS);
    you.press(KeyCode::Enter);
    assert_eq!(*you.host.recovered.lock().unwrap(), [true]);
}

#[test]
fn a_key_goes_to_all_that_can_be_used_and_enter_alone_never_agrees() {
    for mut someone in all_pages() {
        let page = someone.pages.page;
        let there = someone.names();
        let mut reached = std::collections::BTreeSet::new();
        for _ in 0..there.len() {
            someone.press(KeyCode::Tab);
            let focus = someone.pages.hands.focus().copied();
            reached.extend(someone.pages.hands.spots().iter().filter(|spot| Some(spot.act) == focus).map(|spot| spot.name.clone()));
        }
        assert_eq!(reached.len(), there.len(), "{page:?}: {there:?}, but only {reached:?}");
    }
    for mut someone in all_pages() {
        let page = someone.pages.page;
        let lit = someone.pages.hands.focus().copied();
        assert!(!matches!(lit, Some(Tap::Yes | Tap::Enable | Tap::Without | Tap::Skip)), "{page:?}: {lit:?}");
        if matches!(page, Page::Question | Page::Untie | Page::Guard) {
            someone.press(KeyCode::Enter);
            assert!(someone.pages.end != Some(End::Done) && someone.pages.page != Page::Recover, "{page:?}");
            assert!(someone.host.guard() == Guard::Off);
        }
        if page == Page::Look {
            someone.press(KeyCode::Enter);
            assert!(lit.is_none() && someone.pages.page == page);
        }
    }
}

#[test]
fn every_page_works_in_every_window() {
    for mut someone in all_pages() {
        for size in [(0, 0), (1, 1), (9, 700), (700, 9), (60, 60), (200, 150), (320, 240), (960, 640), (u16::MAX, u16::MAX)] {
            someone.size = crate::ui::fair(size);
            someone.look();
            for _ in 0..someone.names().len() {
                someone.press(KeyCode::Tab);
                let focus = someone.pages.hands.focus().copied();
                let spot = someone.pages.hands.spots().iter().find(|spot| Some(spot.act) == focus).unwrap();
                if size.0 >= 200 && size.1 >= 150 {
                    assert_eq!(spot.seen, spot.whole, "{:?} at {size:?}: {} is not all to be seen", someone.pages.page, spot.name);
                }
            }
            for y in [0, 5, i16::MAX] {
                for what in [Pointer::Wheel(i16::MIN), Pointer::Wheel(i16::MAX), Pointer::Moved, Pointer::Left] {
                    someone.pages.take(FromWindow::Pointer { what, x: y, y });
                    someone.look();
                }
            }
            for code in [KeyCode::PageDown, KeyCode::PageUp] {
                someone.press(code);
            }
        }
    }
}

#[test]
fn no_passphrase_is_ever_in_a_picture() {
    for mut someone in all_pages() {
        for size in [(960, 640), (200, 150)] {
            someone.size = size;
            assert!(!someone.look().contains("hunter2"), "{:?}", someone.pages.page);
        }
        someone.pages.finish(End::Left);
        let pages = &someone.pages;
        assert!(pages.secret.is_empty() && pages.again.is_empty() && pages.code.is_empty() && pages.shown.is_empty());
    }
}

#[test]
fn what_an_older_chatty_missed_goes_with_the_passphrase() {
    let mut you = Someone::at(Stub::default(), Page::Unlock);
    you.type_in("a🎲b");
    you.press(KeyCode::Enter);
    assert_eq!(*you.host.alt_gr.lock().unwrap(), if cfg!(windows) { "🎲" } else { "" });
}

/// What a window does by itself: it says that it shows what it is sent, and forgets when told to.
fn answer(seen: &Seen, done: &mut usize) -> Vec<FromWindow> {
    let sent = seen.sent.lock().unwrap();
    let new = sent[*done..].iter().filter_map(|what| match what {
        ToWindow::Show(picture) => Some(FromWindow::Shown(picture.number)),
        ToWindow::Wipe => Some(FromWindow::Wiped),
        _ => None,
    });
    let new = new.collect();
    *done = sent.len();
    new
}

#[test]
fn the_window_is_shown_wiped_and_left_for_the_chat() {
    let (mut glass, seen, happens) = window((960, 640));
    let host = Arc::new(Stub::default());
    let end = std::thread::scope(|scope| {
        let shown = seen.clone();
        scope.spawn(move || {
            let (mut done, mut typed) = (0, false);
            let since = Instant::now();
            // (until it is wiped, the last thing that happens)
            while !shown.sent.lock().unwrap().iter().any(|what| matches!(what, ToWindow::Wipe)) {
                assert!(since.elapsed() < Duration::from_secs(20), "it was never wiped");
                for what in answer(&shown, &mut done) {
                    happens.blocking_send(what).unwrap();
                }
                if !typed && shown.picture().is_some_and(|picture| text_of(&picture).contains("Chatty is locked")) {
                    typed = true;
                    happens.blocking_send(FromWindow::Typed(Zeroizing::new(PASS.into()))).unwrap();
                    happens.blocking_send(FromWindow::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))).unwrap();
                }
                std::thread::yield_now();
            }
        });
        unlock(&mut glass, host).unwrap()
    });
    assert_eq!(end, End::Done);
    assert!(!glass.is_wiped(), "whoever draws next waits for that");
}

#[test]
fn a_window_that_is_closed_ends_every_page_and_one_that_is_gone_is_an_error() {
    let (mut glass, _seen, happens) = window((960, 640));
    happens.try_send(FromWindow::Closed).unwrap();
    assert_eq!(first_run(&mut glass, Arc::new(Stub::default()), false).unwrap(), End::Left);
    happens.try_send(FromWindow::Closed).unwrap();
    assert!(!question(&mut glass, risk()).unwrap(), "that is a no");
    happens.try_send(FromWindow::Closed).unwrap();
    assert_eq!(other(&mut glass, "work", None, Arc::new(|_| Ok(()))).unwrap(), Met::Left);
    happens.try_send(FromWindow::Closed).unwrap();
    trouble(&mut glass, "The clock is not set.").unwrap();
    drop(happens);
    assert!(unlock(&mut glass, Arc::new(Stub::default())).is_err());
}

#[test]
fn a_window_that_does_not_forget_is_ended() {
    let (mut glass, seen, _happens) = window((960, 640));
    glass.wipe().unwrap();
    assert!(unlock(&mut glass, Arc::new(Stub::default())).is_err());
    assert!(seen.ended.load(std::sync::atomic::Ordering::SeqCst) && seen.picture().is_none());
}

#[test]
fn the_passphrase_of_another_profile_is_asked_until_it_opens() {
    let mut pages = Pages::new(None, Page::Other);
    pages.opens = Some(Arc::new(|typed: Typed| if *typed.text == PASS { Ok(()) } else { Err("Wrong passphrase.".into()) }));
    let mut you = Someone { pages, host: Arc::default(), size: (960, 640), picture: Picture::default() }.looking();
    you.type_in("no");
    assert!(you.press(KeyCode::Enter).contains("Wrong passphrase."));
    you.type_in(PASS);
    you.press(KeyCode::Enter);
    assert!(you.pages.end == Some(End::Done) && !you.pages.skipped);
}

#[test]
fn a_window_as_high_as_a_page_asks_shows_all_of_it() {
    for mut someone in all_pages() {
        someone.size = (WINDOW_ALONE as u16, 240);
        someone.look();
        let high = someone.picture.alone.unwrap();
        someone.size.1 = high;
        someone.look();
        assert_eq!(someone.picture.alone, Some(high));
        let whole = |spot: &crate::ui::Spot<Tap>| {
            spot.seen == spot.whole && spot.whole.y >= AROUND && spot.whole.bottom() <= i32::from(high) - AROUND
        };
        assert!(someone.pages.hands.spots().iter().all(whole), "{:?}", someone.pages.page);
    }
}

#[test]
fn a_page_has_one_next_step_and_starts_at_the_left() {
    for someone in all_pages() {
        let main = |shape: &&Shape| matches!(shape, Shape::Fill { color, .. } if *color == colors::YOU_WORD);
        assert!(someone.picture.shapes.iter().filter(main).count() <= 1, "{:?}", someone.pages.page);
        let fields = someone.pages.hands.spots().iter().filter(|spot| spot.kind == Kind::Field);
        assert!(fields.map(|spot| spot.whole.x).collect::<std::collections::BTreeSet<_>>().len() <= 1);
    }
}

/// Look at the pages: `CHATTY_PICTURES=folder cargo test pictures_to_look_at -- --ignored`
#[test]
#[ignore = "it writes pictures for a person"]
fn pictures_to_look_at() {
    use crate::surface::draw::{NoOthers, Painter};
    let folder = std::path::PathBuf::from(std::env::var_os("CHATTY_PICTURES").expect("where to"));
    for mut someone in all_pages() {
        // (a small window as high as the page wants it, one that fills the screen, and the least)
        someone.size = (WINDOW_ALONE as u16, 420);
        someone.look();
        for (w, h) in [(WINDOW_ALONE as u16, someone.picture.alone.unwrap()), (960, 640), (320, 300)] {
            someone.size = (w, h);
            someone.look();
            let mut painter = Painter::default();
            painter.resize(w.into(), h.into(), 96);
            painter.show(someone.picture.shapes.clone(), &mut NoOthers);
            let mut file = format!("P6 {w} {h} 255\n").into_bytes();
            file.extend(painter.pixels().iter().flat_map(|pixel| pixel.to_be_bytes()[1..].to_vec()));
            std::fs::write(folder.join(format!("{:?}-{w}.ppm", someone.pages.page)), file).unwrap();
        }
    }
}
