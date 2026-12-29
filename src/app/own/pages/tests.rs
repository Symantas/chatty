// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::*;
use crate::crypto::{Identity, PublicIdentity};
use crate::surface::{Icon, Picture, Shape};
use crate::ui::window::tests::window;
use tokio::sync::mpsc::UnboundedReceiver;

struct Friends {
    current: Mutex<Option<Conversation>>,
    keys: Vec<(&'static str, PublicIdentity)>,
}

const CODE: &str = "chatty3.k9f2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA7qzd";

impl ChatList for Friends {
    fn prompt(&self) -> String {
        "> ".into()
    }
    fn current(&self) -> Option<Conversation> {
        self.current.lock().unwrap().clone()
    }
    fn conversations(&self) -> Vec<Conversation> {
        let mut all: Vec<_> = self.keys.iter().skip(1).map(|(name, _)| Conversation::Direct((*name).into())).collect();
        if !all.is_empty() {
            all.push(Conversation::Group { name: "friends".into(), members: vec!["bob".into(), "carol".into()] });
        }
        all
    }
    fn open(&self, conversation: Option<Conversation>) {
        *self.current.lock().unwrap() = conversation;
    }
    fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        Default::default()
    }
    fn online(&self, _: &str) -> Option<bool> {
        Some(true)
    }
    fn key(&self, name: Option<&str>) -> Option<PublicIdentity> {
        self.keys.iter().find(|(known, _)| *known == name.unwrap_or("")).map(|(_, key)| *key)
    }
    fn invite(&self) -> Option<String> {
        Some(CODE.into())
    }
}

/// A chat in a window, and what its buttons ask of it.
struct Desk {
    app: ChatApp,
    typed: Typing,
    asked: UnboundedReceiver<Typed>,
}

const SIZE: (u16, u16) = (960, 640);

impl Desk {
    fn new(names: &[&'static str]) -> Desk {
        let me = Identity::generate();
        let app = ChatApp::in_window("Chatty · violet_harbor · over Tor", window(SIZE).0);
        app.unseal(&me).unwrap();
        let mut keys = vec![("", *me.public())];
        keys.extend(names.iter().map(|name| (*name, *Identity::generate().public())));
        app.open_with(Arc::new(|_| Ok(())));
        app.attach(Arc::new(Friends { current: Mutex::new(None), keys }));
        app.set_connection(CONNECTED);
        let (typed, asked) = mpsc::unbounded_channel();
        let desk = Desk { app, typed, asked };
        desk.state().own().size = SIZE;
        desk
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.app.state.lock().unwrap()
    }

    fn tap(&mut self, tap: Tap) {
        self.state().asked.later();
        self.state().tap(tap, &self.typed);
        self.picture();
    }

    fn key(&mut self, code: KeyCode) {
        self.state().event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)), &self.typed);
        self.picture();
    }

    fn write(&mut self, text: &str) {
        text.chars().for_each(|c| self.key(KeyCode::Char(c)));
    }

    fn paste(&mut self, text: &str) {
        self.state().event(Event::Paste(text.into()), &self.typed);
        self.picture();
    }

    fn focus(&self) -> Option<Tap> {
        self.state().own().hands.focus().cloned()
    }

    /// The next act, with its number.
    fn act(&mut self) -> Option<(u32, Act)> {
        while let Ok(typed) = self.asked.try_recv() {
            let act = |number| Some((number, self.state().waiting.take(number)?));
            if let Typed::Do(number) = typed {
                return act(number);
            }
        }
        None
    }

    fn answer(&mut self, number: u32, came: Came) {
        self.state().came(number, came, &self.typed);
        self.picture();
    }

    /// Answer the act that comes next, whatever it is.
    fn answers(&mut self, came: Came) {
        let (number, _) = self.act().expect("something was asked");
        self.answer(number, came);
    }

    fn picture(&self) -> Picture {
        self.state().picture()
    }

    fn words(&self) -> String {
        crate::ui::tests::words(&self.picture())
    }

    fn page(&self) -> Page {
        self.state().own().page.clone()
    }

    fn settings(&mut self, settings: Settings) {
        self.tap(Tap::Go(Page::Settings));
        self.answers(Came::Settings(std::boxed::Box::new(settings)));
    }
}

fn all_set(guard: Guard) -> Settings {
    Settings { guard, recovery: Some(true), bridges: String::new(), profile: "default".into(), others: vec!["work".into()] }
}

fn numbers(code: Option<&str>) -> Compare {
    Compare {
        name: "bob".into(),
        theirs: "2041 7730 9112 0487 5529 3164 8801 6035".into(),
        yours: "1277 4990 7356 2643 0912 6638 1450 7721".into(),
        code: code.map(str::to_owned),
    }
}

/// Every page there is, each with the most that can be on it.
fn pages() -> Vec<(&'static str, Desk)> {
    let bridge = "obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";
    let new = || Desk::new(&["bob", "carol", "mantas"]);
    let mut all: Vec<(&'static str, Desk)> = Vec::new();
    for (name, page) in [
        ("add", Page::Add),
        ("group", Page::Group),
        ("add_to", Page::AddTo("friends".into())),
        ("compare", Page::Compare(numbers(Some(CODE)))),
        (
            "address",
            Page::Address {
                name: "bob".into(), had: "2gzyxa5i … len53wid".into(), new: "7abcdefg … hijklmid".into(), code: CODE.into()
            },
        ),
        ("passphrase", Page::Passphrase),
        ("code", Page::Code(Step::Ask)),
        ("code_typed", Page::Code(Step::Type)),
        ("bridges", Page::Bridges),
        ("profiles", Page::Profiles),
        ("guard", Page::Guard),
    ] {
        let mut desk = new();
        desk.settings(all_set(Guard::Off));
        desk.tap(Tap::Go(page));
        all.push((name, desk));
    }
    for (name, guard) in [
        ("settings", Guard::Off),
        ("settings_partly", Guard::Partly(vec!["the program can be changed".into(), "looking for spy tools".into()])),
        ("settings_on", Guard::On(Some("The kernel layer is not available on Windows.".into()))),
    ] {
        let mut desk = new();
        desk.settings(all_set(guard));
        all.push((name, desk));
    }
    let mut menu = new();
    menu.settings(all_set(Guard::Off));
    menu.tap(Tap::Pick(Pop::LockAfter));
    all.push(("settings_menu", menu));
    let mut again = new();
    again.tap(Tap::Numbers("bob".into()));
    again.answers(Came::Compare(numbers(None)));
    again.tap(Tap::Different);
    all.push(("different", again));
    let mut shown = new();
    shown.tap(Tap::Go(Page::Code(Step::Ask)));
    shown.write("hunter2");
    shown.key(KeyCode::Enter);
    shown.answers(Came::Code(Zeroizing::new("K7QM-2ZXN-9RT4-HW6B-PD3C-VJ8F-1GAY-S5EK".into())));
    all.push(("code_shown", shown));
    for (name, desk) in &mut all {
        match *name {
            "group" => {
                desk.write("friday");
                desk.tap(Tap::Person("bob".into()));
                desk.tap(Tap::Person("carol".into()));
            }
            "bridges" => desk.paste(&format!("{bridge}\n{bridge}")),
            _ => {}
        }
    }
    all.push(("nobody", {
        let mut desk = Desk::new(&[]);
        desk.tap(Tap::Go(Page::Group));
        desk
    }));
    all
}

#[test]
fn every_page_works_at_every_size_and_with_the_keyboard() {
    for (name, mut desk) in pages() {
        for size in [(0, 0), (1, 1), (60, 900), (57, 57), (200, 150), (320, 240), (619, 400), SIZE, (8000, 40), (3000, 2000)] {
            desk.state().own().size = size;
            let picture = desk.picture();
            assert_eq!((picture.width, picture.height), size, "{name}");
            // Down to the end of the page and once more: nothing moves on.
            for _ in 0..200 {
                desk.state().wheel(-500, i32::MAX);
            }
            desk.picture();
            let down = desk.state().own().down;
            let most = desk.state().own().most;
            assert!(down <= most, "{name}");
        }
        // Tab goes round all that is there, and scrolls to it, also in a small window.
        desk.state().own().size = (330, 200);
        desk.picture();
        let all: Vec<Tap> =
            desk.state().own().hands.spots().iter().filter(|s| s.kind != crate::ui::Kind::Beside).map(|s| s.act.clone()).collect();
        assert!(!all.is_empty(), "{name}");
        let mut met = Vec::new();
        for _ in 0..all.len() {
            desk.key(KeyCode::Tab);
            let now = desk.focus().unwrap();
            let state = desk.state();
            let own = state.own.as_ref().unwrap();
            let spot = own.hands.spots().iter().find(|spot| spot.act == now).unwrap();
            assert!(!spot.seen.is_empty(), "{name}: {now:?} is lit where nobody sees it");
            met.push(now);
        }
        assert!(all.iter().all(|tap| met.contains(tap)), "{name}: {all:?} but {met:?}");
    }
}

#[test]
fn numbers_are_whole_or_not_there() {
    for (name, desk) in pages() {
        let whole = match name {
            "compare" => "2041 7730 9112 0487 5529 3164 8801 6035 1277 4990 7356 2643 0912 6638 1450 7721",
            "code_shown" => "K7QM 2ZXN 9RT4 HW6B PD3C VJ8F 1GAY S5EK",
            _ => continue,
        };
        for wide in [90, 150, 230, 330, 700] {
            desk.state().own().size = (wide, 3000);
            let words = desk.words();
            for group in whole.split(' ') {
                assert!(words.lines().any(|line| line == group), "{name} at {wide}: {group} is not whole");
            }
        }
    }
}

#[test]
fn enter_alone_never_agrees() {
    let mut desk = Desk::new(&[]);
    desk.tap(Tap::Go(Page::Add));
    desk.write(CODE);
    desk.key(KeyCode::Enter);
    let (number, act) = desk.act().unwrap();
    assert!(matches!(act, Act::Check(code) if code == CODE));
    desk.answer(number, Came::Compare(numbers(Some(CODE))));
    assert_eq!(desk.focus(), None);
    desk.state().asked.later();
    for _ in 0..5 {
        desk.key(KeyCode::Enter);
        desk.key(KeyCode::Char(' '));
    }
    assert!(desk.act().is_none() && matches!(desk.page(), Page::Compare(_)));
    // None of its buttons looks like the way on.
    let main = Shape::Fill { area: Default::default(), radius: [0; 4], color: colors::YOU_WORD };
    let lit = |shape: &Shape| matches!((shape, &main), (Shape::Fill { color, .. }, Shape::Fill { color: main, .. }) if color == main);
    assert!(!desk.picture().shapes.iter().any(lit));
    // You go there yourself: then it does.
    while desk.focus() != Some(Tap::Same) {
        desk.key(KeyCode::Tab);
    }
    desk.key(KeyCode::Enter);
    assert!(matches!(desk.act(), Some((_, Act::Add(code))) if code == CODE));

    // The same for a new address.
    desk.tap(Tap::Go(Page::Address { name: "bob".into(), had: "a".into(), new: "b".into(), code: CODE.into() }));
    assert_eq!(desk.focus(), None);
    desk.key(KeyCode::Enter);
    assert!(desk.act().is_none());
    desk.tap(Tap::TakeAddress);
    assert!(matches!(desk.act(), Some((_, Act::Readdress { code, had })) if code == CODE && had == "a"));
}

#[test]
fn different_numbers_add_nobody_and_offer_to_remove_a_friend() {
    let mut desk = Desk::new(&["bob"]);
    desk.tap(Tap::Go(Page::Compare(numbers(Some(CODE)))));
    desk.tap(Tap::Different);
    assert!(desk.page() == Page::Add && desk.words().contains("bob is not added") && desk.act().is_none());
    desk.tap(Tap::Go(Page::Compare(numbers(None))));
    assert!(!desk.words().contains("Remove bob"));
    desk.tap(Tap::Different);
    assert!(desk.words().contains("Remove bob") && desk.act().is_none());
}

#[test]
fn enter_goes_through_the_passphrases_and_then_changes_them() {
    let mut desk = Desk::new(&["bob"]);
    desk.tap(Tap::Go(Page::Passphrase));
    for (text, slot) in
        [("the old one", Slot::Old), ("otter lantern gravel tuesday", Slot::New), ("otter lantern gravel tuesday", Slot::Again)]
    {
        assert_eq!(desk.focus(), Some(Tap::Slot(slot)));
        assert!(desk.act().is_none());
        desk.write(text);
        assert!(!desk.words().contains(text), "it is nowhere in the picture");
        desk.key(KeyCode::Enter);
    }
    let Some((number, Act::Passphrase(old, new))) = desk.act() else { panic!("nothing was asked") };
    assert!(*old.text == "the old one" && *new == "otter lantern gravel tuesday");
    assert!(desk.words().contains("One moment"));
    desk.answer(number, Came::Refused("That is not your passphrase.".into()));
    assert!(desk.page() == Page::Passphrase && desk.words().contains("That is not your passphrase."));
}

#[test]
fn a_recovery_code_is_shown_typed_back_and_dropped_with_its_page() {
    let mut desk = Desk::new(&["bob"]);
    let code = "K7QM-2ZXN-9RT4-HW6B";
    let show = |desk: &mut Desk| {
        desk.tap(Tap::Go(Page::Code(Step::Ask)));
        desk.write("mine");
        desk.key(KeyCode::Enter);
        assert!(!desk.words().contains("K7QM"));
        desk.answers(Came::Code(Zeroizing::new(code.into())));
        assert!(desk.words().contains("K7QM"));
    };
    show(&mut desk);
    desk.tap(Tap::Written);
    assert!(!desk.words().contains("K7QM") && desk.focus() == Some(Tap::Slot(Slot::Code)));
    desk.tap(Tap::ShowAgain);
    assert!(desk.words().contains("K7QM"));
    desk.tap(Tap::Written);
    desk.write(code);
    desk.key(KeyCode::Enter);
    assert!(matches!(desk.act(), Some((_, Act::CodeWritten(typed))) if *typed == code));
    // Chatty locks: the code goes, and the chat is to drop it.
    show(&mut desk);
    assert!(desk.state().lock(""));
    desk.picture();
    let empty = {
        let mut state = desk.state();
        let own = state.own();
        own.code.is_none() && own.fields.is_empty() && own.drop_code
    };
    assert!(empty && !desk.words().contains("K7QM"));
}

#[test]
fn a_group_is_made_of_those_you_chose() {
    let mut desk = Desk::new(&["bob", "carol", "mantas"]);
    desk.tap(Tap::Go(Page::Group));
    desk.write("Our Friday");
    assert!(desk.words().contains("a to z"), "a name that will not do is not left without a word");
    for _ in 0..10 {
        desk.key(KeyCode::Backspace);
    }
    desk.write("friday");
    assert!(!desk.words().contains("a to z"));
    desk.tap(Tap::MakeGroup);
    assert!(desk.act().is_none() && desk.words().contains("Choose who is in it"));
    for name in ["mantas", "bob", "carol", "bob"] {
        desk.tap(Tap::Person(name.into()));
    }
    desk.tap(Tap::MakeGroup);
    assert!(matches!(desk.act(), Some((_, Act::NewGroup { name, members })) if name == "friday" && members == ["mantas", "carol"]));
    // Only who is not in it yet can be added.
    desk.tap(Tap::Go(Page::AddTo("friends".into())));
    let there: Vec<Tap> = desk.state().own().hands.spots().iter().map(|spot| spot.act.clone()).collect();
    assert!(there.contains(&Tap::AddPerson("mantas".into())) && !there.contains(&Tap::AddPerson("bob".into())));
}

#[test]
fn settings_say_what_is_on_and_never_more() {
    let mut desk = Desk::new(&["bob"]);
    desk.tap(Tap::Go(Page::Settings));
    let words = desk.words();
    assert!(!words.contains(" is on") && !words.contains(" is off"), "nothing is known of the guard yet");
    desk.answers(Came::Settings(std::boxed::Box::new(all_set(Guard::Partly(vec!["the locked program".into()])))));
    let words = desk.words();
    assert!(words.contains("partly on") && words.contains("the locked program") && words.contains("Try again"));
    desk.settings(all_set(Guard::Off));
    desk.tap(Tap::Go(Page::Guard));
    assert!(desk.act().is_none(), "opening the page enables nothing");
    desk.key(KeyCode::Enter);
    assert!(desk.act().is_none(), "nor does Enter");
    desk.tap(Tap::Guard(true));
    assert!(matches!(desk.act(), Some((_, Act::Guard(true)))));

    desk.state().habits.lock_after = Some(Duration::from_secs(45 * 60));
    let state = desk.state();
    let lock = choices(&state, Pop::LockAfter);
    assert_eq!(
        lock.iter().map(|(name, ..)| name.as_str()).collect::<Vec<_>>(),
        ["After 45 minutes", "After 10 minutes", "After 30 minutes", "Never by itself"]
    );
    assert!(lock.iter().filter(|(.., now)| *now).count() == 1 && lock[0].2);
    assert_eq!(called(Pop::ClearAfter, 120), "After 2 hours");
}

#[test]
fn bridges_are_lines_and_the_cursor_stays_in_their_box() {
    let mut desk = Desk::new(&["bob"]);
    desk.settings(Settings { bridges: "obfs4 1\nobfs4 2".into(), ..all_set(Guard::Off) });
    desk.tap(Tap::Go(Page::Bridges));
    desk.paste(&"\nobfs4 192.0.2.7:443".repeat(12));
    let place = desk.state().own().hands.spots().iter().find(|spot| spot.act == Tap::Slot(Slot::Bridges)).unwrap().whole;
    for key in [KeyCode::End, KeyCode::Home] {
        desk.key(key);
        let picture = desk.picture();
        let cursor = picture.shapes.iter().find_map(|shape| if let Shape::Cursor { x, y, .. } = shape { Some((*x, *y)) } else { None });
        let (x, y) = cursor.expect("it is always there");
        assert!(place.area().holds(x, y) && place.area().holds(x, y + BODY.line as i16 - 1));
    }
    desk.tap(Tap::SaveBridges);
    assert!(matches!(desk.act(), Some((_, Act::Bridges(all))) if all.lines().count() == 14));
}

#[test]
fn a_weak_new_passphrase_says_why_and_keeps_the_one_you_have() {
    let mut desk = Desk::new(&["bob"]);
    desk.tap(Tap::Go(Page::Passphrase));
    for weak in ["password1", "violet_harbor"] {
        for (slot, text) in [(Slot::Old, "mine"), (Slot::New, weak), (Slot::Again, weak)] {
            desk.tap(Tap::Slot(slot));
            if desk.state().own().typed_in(slot).is_empty() {
                desk.write(text);
            }
        }
        desk.tap(Tap::ChangePassphrase);
        assert!(desk.act().is_none() && desk.words().contains("too easy to guess"));
        let typed = |slot| desk.state().own().typed_in(slot).to_owned();
        assert_eq!([typed(Slot::Old), typed(Slot::New), typed(Slot::Again)], ["mine", "", ""]);
        assert_eq!(desk.focus(), Some(Tap::Slot(Slot::New)));
    }
}

#[test]
fn a_friend_you_have_is_not_met_with_silence() {
    let mut desk = Desk::new(&["bob"]);
    desk.tap(Tap::Go(Page::Add));
    assert!(desk.words().lines().any(|line| line == "chatty3."), "an example, as long as nothing is typed");
    desk.write(CODE);
    assert!(!desk.words().lines().any(|line| line == "chatty3."));
    desk.key(KeyCode::Enter);
    desk.answers(Came::Done);
    assert!(desk.page() == Page::Add && desk.words().contains("You have this friend already"));
}

#[test]
fn who_was_removed_is_compared_no_more() {
    let mut desk = Desk::new(&["bob", "carol"]);
    desk.tap(Tap::Go(Page::Compare(numbers(None))));
    desk.tap(Tap::Different);
    desk.tap(Tap::Remove("bob".into()));
    // You left the page for your passphrase: nothing changed.
    desk.answers(Came::Refused(String::new()));
    assert!(matches!(desk.page(), Page::Compare(_)));
    desk.tap(Tap::Remove("bob".into()));
    desk.answers(Came::Said("Removed bob.".into()));
    assert_eq!(desk.page(), Page::Chat);
}

#[test]
fn the_list_of_profiles_is_fresh() {
    let mut desk = Desk::new(&["bob"]);
    desk.settings(all_set(Guard::Off));
    desk.tap(Tap::Go(Page::Profiles));
    desk.answers(Came::Settings(std::boxed::Box::new(all_set(Guard::Off))));
    desk.write("travel");
    desk.key(KeyCode::Enter);
    let (number, act) = desk.act().unwrap();
    assert!(matches!(act, Act::NewProfile(name) if name == "travel"));
    desk.answer(number, Came::Done);
    let (number, act) = desk.act().expect("it looks again");
    assert!(matches!(act, Act::Look) && !desk.words().contains("travel"));
    desk.answer(number, Came::Settings(std::boxed::Box::new(Settings { others: vec!["travel".into()], ..all_set(Guard::Off) })));
    assert!(desk.words().contains("travel"));
}

#[test]
fn who_is_chosen_has_a_tick_and_what_opens_a_menu_an_arrow() {
    let count =
        |desk: &Desk, icon| desk.picture().shapes.iter().filter(|shape| matches!(shape, Shape::Icon { icon: i, .. } if *i == icon)).count();
    let mut desk = Desk::new(&["bob", "carol"]);
    desk.tap(Tap::Go(Page::Group));
    assert_eq!(count(&desk, Icon::Tick), 0);
    desk.tap(Tap::Person("bob".into()));
    assert_eq!(count(&desk, Icon::Tick), 1);
    desk.settings(all_set(Guard::Off));
    assert_eq!(count(&desk, Icon::Down), 3);
}

#[test]
fn what_is_said_is_seen_in_a_small_window_too() {
    let mut desk = Desk::new(&["bob"]);
    desk.state().own().size = (320, 240);
    desk.tap(Tap::Go(Page::Compare(numbers(None))));
    desk.tap(Tap::Different);
    assert!(desk.words().contains("Someone may be in between"));
    // A page that got shorter is not left scrolled past its end.
    desk.state().own().size = (320, 2000);
    assert!(desk.words().contains("Call bob") && desk.state().own().down == 0);
}

/// To look at them: CHATTY_PICTURES=folder cargo test --lib draw_the_pages -- --ignored
#[test]
#[ignore = "draws pictures to look at"]
fn draw_the_pages() {
    let folder = std::path::PathBuf::from(std::env::var_os("CHATTY_PICTURES").expect("a folder for them"));
    for (name, desk) in pages() {
        for (end, (w, h)) in [("", (880, 600)), ("_small", (400, 480))] {
            desk.state().own().size = (w, h);
            let mut painter = crate::surface::draw::Painter::default();
            painter.resize(w.into(), h.into(), 96);
            painter.show(desk.picture().shapes, &mut crate::surface::draw::NoOthers);
            let mut out = format!("P6 {w} {h} 255\n").into_bytes();
            out.extend(painter.pixels().iter().flat_map(|pixel| pixel.to_be_bytes().into_iter().skip(1)));
            std::fs::write(folder.join(format!("{name}{end}.ppm")), out).unwrap();
        }
    }
}
