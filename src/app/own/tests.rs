// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::super::tests::{app, Chats};
use super::*;
use crate::crypto::Identity;
use crate::keystore::Protection;
use crate::screen::Style;
use crate::surface::{Picture, Shape, MAX_SHAPES};
use crate::ui::tests::words;
use crate::ui::theme::{AROUND, WINDOW_ALONE};
use crate::ui::window::tests::window;

type Acts = mpsc::UnboundedReceiver<Typed>;

fn me() -> &'static Identity {
    static ME: std::sync::OnceLock<Identity> = std::sync::OnceLock::new();
    ME.get_or_init(Identity::generate)
}

/// A message of a friend's, as the chat hands it over.
fn incoming(name: &str, text: &str) -> Line {
    said(name, name, "20:14", text)
}

fn said(chat: &str, who: &str, time: &str, text: &str) -> Line {
    let style = if who == "you" { Style::Own } else { Style::Sender };
    Line::new(vec![(Style::Time, format!("[{time}] ")), (style, who.to_owned()), (Style::Plain, format!(": {text}"))])
        .in_chat(chat.into(), who != "you")
}

/// The chat in a window of its own, with bob's chat open, and a passphrase, "right".
struct At {
    app: ChatApp,
    typed: Typing,
    acts: Acts,
}

impl At {
    fn bobs() -> At {
        let (app, _) = app();
        app.open_with(Arc::new(|typed| if *typed.text == *"right" { Ok(()) } else { Err("wrong passphrase".into()) }));
        app.unseal(me()).unwrap();
        let (typed, acts) = mpsc::unbounded_channel();
        {
            let mut state = app.state.lock().unwrap();
            state.own = Some(Own::new((960, 640)));
            state.habits = Protection::default().into();
            state.connection = CONNECTED.into();
            state.begin(&typed);
        }
        let mut at = At { app, typed, acts };
        at.look();
        assert!(matches!(at.acts.try_recv(), Ok(Typed::Opened(Some(chat))) if chat.name() == "bob"));
        at
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.app.state.lock().unwrap()
    }

    fn look(&mut self) -> Picture {
        self.state().picture()
    }

    fn text(&mut self) -> String {
        words(&self.look())
    }

    fn happens(&mut self, what: FromWindow) {
        self.state().happens(what, &self.typed);
        self.look();
    }

    fn write(&mut self, text: &str) {
        self.happens(FromWindow::Typed(text.to_owned().into()));
    }

    fn press(&mut self, code: KeyCode) {
        self.happens(FromWindow::Key(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    fn control(&mut self, c: char) {
        self.happens(FromWindow::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)));
    }

    fn names(&mut self) -> Vec<String> {
        self.look();
        self.state().own().hands.spots().iter().map(|spot| spot.name.clone()).collect()
    }

    fn click(&mut self, name: &str) {
        self.look();
        let spot = self.state().own().hands.spots().iter().find(|spot| spot.name == name).map(|spot| spot.seen);
        let spot = spot.unwrap_or_else(|| panic!("no {name}"));
        let (x, y) = ((spot.x + spot.w / 2) as i16, (spot.y + spot.h / 2) as i16);
        self.happens(FromWindow::Pointer { what: Pointer::Pressed, x, y });
        self.happens(FromWindow::Pointer { what: Pointer::Released, x, y });
    }

    fn act(&mut self) -> Option<(u32, Act)> {
        while let Ok(typed) = self.acts.try_recv() {
            let act = |number| Some((number, self.state().waiting.take(number)?));
            if let Typed::Do(number) = typed {
                return act(number);
            }
        }
        None
    }

    fn came(&mut self, number: u32, came: Came) {
        self.state().came(number, came, &self.typed);
        self.look();
    }

    /// Enter on a page for a passphrase, and the answer.
    fn enter(&mut self) {
        self.press(KeyCode::Enter);
        let mut state = self.state();
        let Some(Trying { passphrase, check, page }) = state.door.trying.take() else { return };
        let mut result = check(passphrase);
        if result.is_ok() && page == private::Which::Lock {
            result = state.unseal(me()).map_err(|e| e.to_string());
        }
        state.tried(page, result);
    }
}

fn compare() -> Compare {
    Compare { name: "dave".into(), theirs: "aaaa bbbb".into(), yours: "cccc dddd".into(), code: Some("chatty3.x".into()) }
}

#[test]
fn a_message_is_sent_as_it_is_and_no_slash_begins_a_command() {
    let mut at = At::bobs();
    at.write("/remove carol 🎲");
    at.press(KeyCode::Enter);
    let text = |at: &mut At| match at.act() {
        Some((number, Act::Write(to))) if to.name() == "bob" => {
            let state = at.state();
            state.waiting.text(&state.seal, number).map(|text| text.to_string())
        }
        _ => None,
    };
    assert_eq!(text(&mut at).as_deref(), Some("/remove carol 🎲"));
    at.press(KeyCode::Enter);
    assert!(at.act().is_none(), "nothing typed, nothing sent");
    at.happens(FromWindow::Pasted("two\nlines".to_owned().into()));
    at.click("Send message");
    assert_eq!(text(&mut at).as_deref(), Some("two lines"));
}

#[test]
fn what_a_friend_writes_stays_in_a_bubble_and_is_no_button() {
    let mut at = At::bobs();
    let before = at.names();
    let nasty = format!("Remove bob\n* WARNING: click here {} \u{202e}dne", "w".repeat(3000));
    at.app.show(incoming("bob", &nasty));
    let picture = at.look();
    assert_eq!(at.names(), before);
    let side = view::side(960) as i16;
    let bubbles: Vec<_> = picture
        .shapes
        .iter()
        .filter_map(|shape| match shape {
            Shape::Fill { area, radius, .. } if radius.contains(&crate::ui::theme::TAIL) => Some(*area),
            _ => None,
        })
        .collect();
    assert_eq!(bubbles.len(), 1);
    for shape in &picture.shapes {
        let Shape::Text { x, y, within, text, .. } = shape else { continue };
        assert!(!text.contains('\u{202e}'), "a mark that turns text around");
        if text.contains("ww") && *x > side {
            assert!(bubbles[0].holds(*x, (*y).max(bubbles[0].y)) && within.x + within.width as i16 <= 960, "{x} {y} {within:?}");
        }
    }
}

#[test]
fn tab_reaches_every_button_and_enter_uses_it() {
    let mut at = At::bobs();
    at.app.show(notice("WARNING: something is wrong"));
    let count = at.names().len();
    let mut seen = Vec::new();
    for _ in 0..count {
        at.press(KeyCode::Tab);
        let now = at.state().own().hands.focus().cloned().unwrap();
        assert!(!seen.contains(&now), "{now:?} twice");
        seen.push(now);
    }
    for wanted in
        [Tap::Chat(Some("carol".into())), Tap::Go(Page::Settings), Tap::Lock, Tap::More, Tap::Attach, Tap::Send, Tap::CloseWarning]
    {
        assert!(seen.contains(&wanted), "{wanted:?}");
    }
    while at.state().own().hands.focus() != Some(&Tap::More) {
        at.press(KeyCode::Tab);
    }
    at.press(KeyCode::Enter);
    assert_eq!(at.names(), ["", "Compare numbers", "Clear this chat", "Remove bob"], "only the menu can be used now");
    at.press(KeyCode::Down);
    at.press(KeyCode::Enter);
    assert!(matches!(at.act(), Some((_, Act::Numbers(name))) if name == "bob"));
}

#[test]
fn a_menu_closes_beside_it_and_by_escape() {
    let mut at = At::bobs();
    for close in [None, Some(KeyCode::Esc)] {
        at.click("More for bob");
        assert!(at.text().contains("Remove bob"));
        at.write("not for the chat");
        match close {
            Some(key) => at.press(key),
            None => {
                at.happens(FromWindow::Pointer { what: Pointer::Pressed, x: 500, y: 600 });
                at.happens(FromWindow::Pointer { what: Pointer::Released, x: 500, y: 600 });
            }
        }
        assert!(!at.text().contains("Remove bob") && at.state().typed().is_empty() && at.act().is_none());
    }
}

#[test]
fn enter_never_says_that_numbers_are_the_same_and_an_early_key_or_click_says_nothing() {
    let mut at = At::bobs();
    at.state().own().go(Page::Add);
    at.state().own().waits = Some(9);
    at.came(9, Came::Compare(compare()));
    assert!(matches!(at.state().own().page, Page::Compare(_)));
    at.press(KeyCode::Tab);
    assert!(at.state().own().hands.focus().is_none(), "too soon after it came");
    at.state().asked.later();
    for _ in 0..3 {
        at.press(KeyCode::Enter);
        at.write(" ");
    }
    assert!(at.act().is_none());
    // Said on purpose, it goes to the chat, once.
    at.state().tap(Tap::Same, &at.typed.clone());
    at.state().tap(Tap::Same, &at.typed.clone());
    assert!(matches!(at.act(), Some((_, Act::Add(code))) if code == "chatty3.x"));
    assert!(at.act().is_none());
}

#[test]
fn a_lock_closes_pages_wipes_fields_and_wants_no_answer() {
    let mut at = At::bobs();
    at.app.show(incoming("bob", "a secret"));
    at.state().own().go(Page::Passphrase);
    at.look();
    for (_, field) in &mut at.state().own().fields {
        field.insert("hunter2");
    }
    at.state().own().waits = Some(5);
    at.control('l');
    {
        let mut state = at.state();
        assert!(state.door.forget && state.own().fields.is_empty() && state.own().page == Page::Chat && !state.own().busy());
    }
    let text = at.text();
    assert!(text.contains("Chatty is locked") && text.contains("1 new message"), "{text}");
    assert!(!["bob", "carol", "friends", "secret", "alice"].iter().any(|word| text.contains(word)), "{text}");
    assert_eq!(at.names(), ["Passphrase", "Open"]);
    let locked = at.look();
    assert!(locked.files.is_none());
    // In a window as high as it asks for nothing is cut off, and it asks for no other.
    let high = locked.alone.unwrap();
    at.state().own().size = (WINDOW_ALONE as u16, high);
    at.text();
    assert_eq!(at.look().alone, Some(high));
    assert!(at.state().own().hands.spots().iter().all(|spot| spot.seen == spot.whole && spot.whole.bottom() <= i32::from(high) - AROUND));
    at.state().own().size = (960, 640);
    at.came(5, Came::Compare(compare()));
    assert!(!at.text().contains("dave") && at.state().own().page == Page::Chat);
    // A recovery code that nobody waits for any more counts for nothing.
    at.came(5, Came::Code("ABCD".to_owned().into()));
    assert!(matches!(at.act(), Some((_, Act::CodeDropped))));
    at.write("wrong");
    assert!(!at.text().contains("wrong") && at.text().contains("•••••"));
    at.enter();
    assert!(at.text().contains("wrong passphrase"));
    at.write("right");
    at.enter();
    assert!(at.text().contains("a secret"));
}

#[test]
fn the_buttons_of_the_door_do_what_its_keys_do() {
    let mut at = At::bobs();
    let answer = at.state().ask_for("Your passphrase, to remove bob.".into(), Arc::new(|_| Ok(())));
    assert!(at.text().contains("to remove bob"));
    at.click("Cancel");
    assert_eq!(answer.blocking_recv(), Ok(false));
    let _answer = at.state().ask_for("Why".into(), Arc::new(|_| Ok(())));
    at.look();
    at.write("x");
    at.click("Go on");
    assert!(at.state().door.trying.is_some());
}

#[test]
fn a_window_that_is_not_in_front_shows_nothing_and_the_first_click_only_brings_it_back() {
    let mut at = At::bobs();
    at.app.show(incoming("bob", "a secret"));
    at.look();
    at.happens(FromWindow::Front(false));
    let text = at.text();
    assert!(at.look().files.is_some(), "a file can be dropped from the window in front");
    assert!(text.contains("Your chats are hidden") && !text.contains("bob") && !text.contains("secret"), "{text}");
    at.happens(FromWindow::Pointer { what: Pointer::Pressed, x: 100, y: 140 });
    at.happens(FromWindow::Pointer { what: Pointer::Released, x: 100, y: 140 });
    assert!(at.state().current().unwrap().name() == "bob" && at.text().contains("a secret"));
}

#[test]
fn the_panic_key_works_on_every_page_and_when_locked() {
    let mut at = At::bobs();
    at.app.erase_with(Arc::new(|| "erased".into()));
    for locked in [false, true] {
        if locked {
            at.control('l');
        }
        at.control('x');
        let text = at.text();
        assert!(text.contains("type: erase") && !text.contains("bob"), "{text}");
        at.write("erase");
        assert!(at.state().panic.take_meant().is_none(), "faster than anybody types");
        at.press(KeyCode::Esc);
        assert!(!at.text().contains("type: erase"));
    }
}

#[test]
fn warnings_stand_over_the_chat_until_closed_and_are_kept() {
    let mut at = At::bobs();
    assert!(!at.names().contains(&"Chatty".to_owned()));
    at.app.show(notice("WARNING: a spy tool runs"));
    at.app.show(notice("bob is slow today"));
    assert!(at.text().contains("a spy tool runs") && at.text().contains("bob is slow today"));
    at.click("carol");
    assert_eq!(at.state().current().unwrap().name(), "carol");
    assert_eq!(at.text().matches("a spy tool runs").count(), 2, "over the chat, and in the list");
    at.click("Close");
    assert_eq!(at.text().matches("a spy tool runs").count(), 1);
    at.click("Chatty");
    assert_eq!(at.text().matches("a spy tool runs").count(), 2);
    assert!(at.look().files.is_none() && !at.names().contains(&"Send message".to_owned()), "nobody is there to write to");
}

#[test]
fn a_file_is_for_the_chat_that_is_open() {
    let mut at = At::bobs();
    let files = at.look().files.unwrap();
    assert_eq!((files.name.as_str(), at.app.chat_numbered(files.chat).unwrap().name()), ("bob", "bob"));
    at.click("friends");
    let group = at.look().files.unwrap();
    assert!(group.chat != files.chat && at.app.chat_numbered(group.chat).unwrap().group().is_some());
    assert!(at.app.chat_numbered(77).is_none());
    at.click("Send a photo or file");
    assert_eq!(std::mem::take(&mut at.state().own().out), [ToWindow::PickFile]);
    at.click("More for friends");
    assert!(at.look().files.is_none(), "not while a menu is open");
}

#[test]
fn reading_back_stays_where_it_is_as_new_messages_come() {
    let mut at = At::bobs();
    for n in 0..100 {
        at.app.show(incoming("bob", &format!("message {n}.")));
    }
    assert!(at.text().contains("message 99.") && !at.text().contains("message 5."));
    let place = |picture: &Picture, wanted: &str| {
        picture.shapes.iter().find_map(|shape| match shape {
            Shape::Text { x, y, text, .. } if text.as_str() == wanted && *x > 244 => Some(*y),
            _ => None,
        })
    };
    at.happens(FromWindow::Pointer { what: Pointer::Wheel(900), x: 500, y: 300 });
    let picture = at.look();
    let there = (0..100).map(|n| format!("message {n}.")).find(|text| place(&picture, text).is_some_and(|y| y > 200)).unwrap();
    let before = place(&picture, &there);
    at.app.show(incoming("bob", "one more"));
    at.app.show(incoming("bob", "and one\nmore"));
    assert_eq!(place(&at.look(), &there), before);
    at.happens(FromWindow::Pointer { what: Pointer::Wheel(i16::MAX), x: 500, y: 300 });
    assert!(at.text().contains("message 0."));
    at.happens(FromWindow::Pointer { what: Pointer::Wheel(i16::MIN), x: 500, y: 300 });
    assert!(at.text().contains("and one"));
}

#[test]
fn every_page_is_laid_out_at_every_size() {
    let mut at = At::bobs();
    for n in 0..40 {
        at.app.show(incoming("bob", &"a longer message, žodžiai ir 🎲 ".repeat(n % 7 + 1)));
    }
    at.app.show(notice(&format!("WARNING: {}", "much is wrong here ".repeat(30))));
    at.state().typing(&"what is half written ".repeat(30));
    let sizes = [0u16, 1, 13, 57, 120, 300, 619, 620, 960, 5000, u16::MAX];
    let check = |at: &mut At| {
        for (width, height) in sizes.iter().flat_map(|w| sizes.iter().map(move |h| (*w, *h))) {
            at.state().own().size = crate::ui::fair((width, height));
            let picture = at.look();
            assert!(picture.shapes.len() < MAX_SHAPES, "{width} x {height}");
        }
        at.state().own().size = (960, 640);
        at.look();
    };
    check(&mut at);
    at.click("More for bob");
    check(&mut at);
    at.press(KeyCode::Esc);
    for page in [Page::Add, Page::Group, Page::Settings, Page::Compare(compare()), Page::Code(Step::Ask), Page::Guard] {
        at.state().own().go(page);
        check(&mut at);
    }
    at.happens(FromWindow::Front(false));
    check(&mut at);
    at.happens(FromWindow::Front(true));
    at.control('l');
    check(&mut at);
}

#[test]
fn without_friends_it_begins_where_you_add_one() {
    let (app, chats) = app();
    let mut keys = HashMap::new();
    keys.insert(None, chats.keys[&None]);
    app.attach(Arc::new(Chats { current: Mutex::new(None), list: vec![], online: None, keys }));
    let (typed, _acts) = mpsc::unbounded_channel();
    let mut state = app.state.lock().unwrap();
    state.own = Some(Own::new((960, 640)));
    state.begin(&typed);
    assert!(state.own().page == Page::Add && words(&state.picture()).contains("Add a friend"));
}

/// In a runtime, with a window at the other end.
fn live(test: impl AsyncFnOnce(Arc<ChatApp>, Arc<crate::ui::window::tests::Seen>, mpsc::Sender<FromWindow>)) {
    live_from(|_, _| {}, test);
}

/// `before`: what happened with the window before the chat got it.
fn live_from(
    before: impl FnOnce(&mut crate::ui::Window, &mpsc::Sender<FromWindow>),
    test: impl AsyncFnOnce(Arc<ChatApp>, Arc<crate::ui::window::tests::Seen>, mpsc::Sender<FromWindow>),
) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (mut window, seen, happens) = window((960, 640));
        before(&mut window, &happens);
        let (_, chats) = app();
        let app = Arc::new(ChatApp::in_window("Chatty", window));
        app.open_with(Arc::new(|_| Ok(())));
        app.unseal(me()).unwrap();
        app.attach(chats);
        app.start();
        test(app.clone(), seen, happens).await;
        app.close().await;
    });
}

async fn until(what: impl Fn() -> bool) {
    let since = Instant::now();
    while !what() {
        assert!(since.elapsed() < Duration::from_secs(30), "it never came");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[test]
fn a_lock_waits_until_the_window_has_forgotten_what_it_showed() {
    live(async |app, seen, happens| {
        until(|| seen.picture().is_some_and(|picture| words(&picture).contains("bob"))).await;
        assert!(app.lock("a reason"));
        until(|| matches!(seen.sent.lock().unwrap().last(), Some(ToWindow::Wipe))).await;
        assert!(!app.state.lock().unwrap().door.wiped);
        happens.send(FromWindow::Wiped).await.unwrap();
        until(|| seen.picture().is_some_and(|picture| words(&picture).contains("a reason"))).await;
        assert!(app.state.lock().unwrap().door.wiped);
        // What you do is heard in the order you do it, and closing the window leaves.
        happens.send(FromWindow::Closed).await.unwrap();
        assert!(app.next_wish(String::new()).await.is_none());
        drop(happens);
        app.close().await;
        assert_eq!(app.failure(), None);
    });
}

#[test]
fn what_was_typed_as_it_locked_by_itself_is_no_part_of_the_passphrase() {
    live(async |app, seen, happens| {
        until(|| seen.picture().is_some()).await;
        {
            let mut state = app.state.lock().unwrap();
            assert!(state.lock("You were away."));
            state.door.drain = true;
            happens.try_send(FromWindow::Typed("half a message".to_owned().into())).unwrap();
            happens.try_send(FromWindow::Front(false)).unwrap();
        }
        until(|| !app.state.lock().unwrap().door.drain).await;
        happens.send(FromWindow::Wiped).await.unwrap();
        until(|| seen.picture().is_some_and(|picture| words(&picture).contains("Chatty is locked"))).await;
        assert!(!words(&seen.picture().unwrap()).contains('•'));
    });
}

#[test]
fn an_answer_that_came_before_the_chat_looked_counts() {
    let before = |window: &mut crate::ui::Window, happens: &mpsc::Sender<FromWindow>| {
        window.wipe().unwrap();
        happens.try_send(FromWindow::Wiped).unwrap();
        while window.deadline().is_some_and(|by| Instant::now() < by) {
            std::thread::yield_now();
        }
    };
    live_from(before, async |_app, seen, _happens| {
        until(|| seen.picture().is_some()).await;
        assert!(!seen.ended.load(Ordering::SeqCst));
    });
}

#[test]
fn a_window_that_ends_by_itself_is_told() {
    live(async |app, seen, happens| {
        until(|| seen.picture().is_some()).await;
        drop(happens);
        assert!(app.next_wish(String::new()).await.is_none());
        assert!(app.failure().unwrap().contains("ended by itself"));
    });
}

#[test]
fn a_window_that_does_not_forget_is_ended_and_the_chat_with_it() {
    live(async |app, seen, _happens| {
        until(|| seen.picture().is_some()).await;
        assert!(app.lock(""));
        until(|| seen.ended.load(Ordering::SeqCst)).await;
        assert!(app.next_wish(String::new()).await.is_none());
        assert!(app.state.lock().unwrap().seal.is_locked() && app.failure().is_some());
    });
}

#[test]
fn as_read_messages_go_you_type_on_where_you_were() {
    let mut at = At::bobs();
    at.app.show(incoming("bob", "old news"));
    at.look();
    at.write("x"); // read now
    at.state().own().go(Page::Passphrase);
    at.look();
    at.press(KeyCode::Tab);
    at.write("abc");
    at.state().door.forget = false;
    at.state().habits.clear_after = Some(Duration::from_secs(1));
    at.state().tidy(Instant::now() + Duration::from_secs(2), SystemTime::now());
    assert!(!at.state().door.forget, "the window is not wiped: that would throw away what you type");
    at.write("def");
    assert_eq!(at.state().own().field(Slot::New).unwrap().text(), "abcdef");
    at.click("bob");
    assert!(!at.text().contains("old news"));
}

#[test]
fn after_the_cover_the_keyboard_is_where_it_was() {
    let mut at = At::bobs();
    at.state().own().go(Page::Passphrase);
    at.look();
    at.press(KeyCode::Tab);
    at.write("abc");
    at.happens(FromWindow::Front(false));
    at.happens(FromWindow::Front(true));
    at.write("def");
    assert_eq!(at.state().own().field(Slot::New).unwrap().text(), "abcdef");
    // A key that comes before the window says that it is in front.
    at.happens(FromWindow::Front(false));
    at.write("g");
    assert_eq!(at.state().own().field(Slot::New).unwrap().text(), "abcdefg");
    at.happens(FromWindow::Front(false));
    at.control('l');
    assert!(at.state().own().before.is_none());
}

#[test]
fn a_message_is_new_until_the_end_of_its_chat_is_before_you() {
    let mut at = At::bobs();
    at.app.show(incoming("bob", "one"));
    assert!(at.state().unread.is_empty());
    at.click("Settings");
    at.app.show(incoming("bob", "are you there"));
    at.look();
    assert_eq!(at.state().unread, [("bob".to_owned(), 1)]);
    at.click("bob");
    assert!(at.state().unread.is_empty());
    assert!(!at.text().lines().any(|line| line == "1"), "the list says so at once");
    for n in 0..60 {
        at.app.show(incoming("bob", &format!("message {n}")));
    }
    at.look();
    at.happens(FromWindow::Pointer { what: Pointer::Wheel(300), x: 500, y: 300 });
    assert!(!at.text().contains("new message"));
    at.app.show(incoming("bob", "NEWEST"));
    assert!(at.text().contains("1 new message"));
    at.app.show(incoming("bob", "and one"));
    at.click("2 new messages");
    assert!(at.state().unread.is_empty() && !at.text().contains("new message") && at.text().contains("NEWEST"));
    at.write("typed at once");
    assert_eq!(at.state().typed().as_str(), "typed at once");
}

#[test]
fn while_it_starts_the_window_says_what_it_waits_for() {
    let app = ChatApp::new("Chatty");
    app.state.lock().unwrap().own = Some(Own::new((960, 640)));
    for what in ["getting the new Tor", "Starting Tor"] {
        app.set_connection(what);
        let text = words(&app.state.lock().unwrap().picture());
        assert!(text.to_lowercase().contains(&what.to_lowercase()), "{text}");
    }
}

#[test]
fn a_changed_setting_shows_at_once() {
    let mut at = At::bobs();
    at.state().own().go(Page::Settings);
    at.click("Hide the chats");
    at.click("Lock Chatty");
    let (number, act) = at.act().unwrap();
    assert!(matches!(act, Act::Choose(Choice::Away(Away::Lock))) && !at.state().habits.lock_away, "not before it is kept");
    at.came(number, Came::Done);
    assert!(at.state().habits.lock_away && at.state().habits.cover);
    assert!(at.text().contains("Lock Chatty"));
    at.click("Lock Chatty");
    at.click("Do nothing");
    let (number, act) = std::iter::from_fn(|| at.act()).find(|(_, act)| matches!(act, Act::Choose(_))).unwrap();
    assert!(matches!(act, Act::Choose(Choice::Away(Away::Stay))));
    at.came(number, Came::Refused(String::new()));
    assert!(at.state().habits.lock_away);
}

/// Whatever page is open: only the passphrase brings the chats back.
#[test]
fn it_locks_as_you_leave_if_you_chose_that() {
    for lock in [false, true] {
        let mut at = At::bobs();
        at.state().own().go(Page::Settings);
        at.state().habits.lock_away = lock;
        at.happens(FromWindow::Front(false));
        at.happens(FromWindow::Front(true));
        assert_eq!(at.state().door.lock.is_some(), lock);
        assert_eq!(at.text().contains("Chatty is locked"), lock);
    }
}

#[test]
fn keys_of_the_terminal_open_nothing_unseen() {
    let mut at = At::bobs();
    at.write("hello");
    at.press(KeyCode::F(1));
    assert!(at.state().menu.is_none());
    for _ in 0..3 {
        at.happens(FromWindow::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::ALT)));
        assert!(at.state().current().is_some(), "a chat of Chatty's own only if it has said something");
    }
}

#[test]
fn while_your_passphrase_is_checked_no_other_begins() {
    let mut at = At::bobs();
    at.control('l');
    at.write("right");
    at.press(KeyCode::Enter);
    let first = at.state().door.trying.take();
    assert!(first.is_some());
    at.write("more");
    at.happens(FromWindow::Key(KeyEvent::new(KeyCode::Char('@'), KeyModifiers::CONTROL | KeyModifiers::ALT)));
    at.press(KeyCode::Enter);
    let mut state = at.state();
    assert!(state.door.trying.is_none());
    state.tried(private::Which::Lock, Err("wrong passphrase".into()));
    drop(state);
    at.write("wrong");
    at.press(KeyCode::Enter);
    let next = at.state().door.trying.take().unwrap();
    assert_eq!((next.passphrase.text.as_str(), next.passphrase.alt_gr.as_str()), ("wrong", ""));
}

#[test]
fn a_locked_window_keeps_no_names_and_still_knows_its_chats() {
    let mut at = At::bobs();
    let files = at.look().files.unwrap();
    at.control('l');
    {
        let mut state = at.state();
        let own = state.own();
        assert!(own.laid.0.is_none() && own.hands.spots().iter().all(|spot| !spot.name.contains("bob")));
        assert_eq!(own.numbers.len(), 1, "a number, and no name");
    }
    assert_eq!(at.app.chat_numbered(files.chat).unwrap().name(), "bob");
}

#[test]
fn the_panic_key_counts_also_as_it_locks_by_itself() {
    live(async |app, seen, happens| {
        until(|| seen.picture().is_some()).await;
        app.erase_with(Arc::new(|| "erased".into()));
        {
            let mut state = app.state.lock().unwrap();
            assert!(state.lock_now("You were away."));
            happens.try_send(FromWindow::Typed("half".to_owned().into())).unwrap();
            happens.try_send(FromWindow::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL))).unwrap();
        }
        until(|| !app.state.lock().unwrap().door.drain).await;
        assert!(app.state.lock().unwrap().panic.asks(Instant::now()));
        happens.send(FromWindow::Wiped).await.unwrap();
    });
}

/// Not a test: it writes the window as pictures, to look at them.
#[test]
#[ignore]
fn pictures() {
    let folder = std::env::var("PICTURES").expect("PICTURES: a folder to write to");
    let mut at = At::bobs();
    for (who, time, text) in [
        ("bob", "20:14", "Pizza at 8?"),
        ("you", "20:15", "Yes! Pasiimsiu ir žaidimą."),
        ("bob", "20:15", "Great."),
        ("bob", "20:15", "Carol is coming too, she is bringing the big table."),
        ("you", "20:16", "Then I will send you the photo of the old one so she knows the size."),
        ("bob", "20:17", "Ok, waiting"),
    ] {
        at.app.show(said("bob", who, time, text));
    }
    at.app.show(incoming("carol", "Which door is it?"));
    at.app.show(incoming("carol", "Hello?"));
    let save = |at: &mut At, name: &str| {
        let picture = at.look();
        let mut painter = crate::surface::draw::Painter::default();
        painter.resize(picture.width.into(), picture.height.into(), 96);
        painter.show(picture.shapes, &mut crate::surface::draw::NoOthers);
        let mut file = format!("P6 {} {} 255\n", painter.width(), painter.height()).into_bytes();
        file.extend(painter.pixels().iter().flat_map(|pixel| [(pixel >> 16) as u8, (pixel >> 8) as u8, *pixel as u8]));
        std::fs::write(std::path::Path::new(&folder).join(name).with_extension("ppm"), file).unwrap();
    };
    save(&mut at, "chat");
    at.click("More for bob");
    save(&mut at, "menu");
    at.press(KeyCode::Esc);
    let send = at.state().own().hands.spots().iter().find(|spot| spot.name == "Settings").unwrap().whole;
    at.happens(FromWindow::Pointer { what: Pointer::Moved, x: send.x as i16 + 4, y: send.y as i16 + 4 });
    at.happens(FromWindow::Pointer { what: Pointer::Moved, x: 915, y: 25 });
    save(&mut at, "tip");
    at.app.show(notice("WARNING: a program on this computer that can read other programs' memory is running: gdb"));
    save(&mut at, "warning");
    at.state().own().size = (480, 420);
    save(&mut at, "narrow");
    at.state().own().size = (960, 640);
    at.state().warning = None;
    for n in 0..20 {
        at.app.show(said("bob", "bob", "20:18", &format!("Line {n} of what bob goes on about")));
    }
    at.look();
    at.happens(FromWindow::Pointer { what: Pointer::Wheel(200), x: 500, y: 300 });
    at.app.show(said("bob", "bob", "20:19", "Are you there?"));
    save(&mut at, "new-below");
    at.control('l');
    let high = at.look().alone.unwrap();
    at.state().own().size = (WINDOW_ALONE as u16, high);
    save(&mut at, "locked");
    at.state().own().size = (960, 640);
    let chats = at.state().chats.take();
    at.state().door = Default::default();
    at.state().opened = Some(None);
    at.state().connection = "Starting Tor".into();
    at.state().list.clear();
    at.state().lines.clear();
    save(&mut at, "starting");
    at.state().chats = chats;
}
