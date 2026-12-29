// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::super::{colors, text, Area, FilesTo, Weight};
use super::*;
use crate::clean::Kind;

const SIZE: (u16, u16) = (960, 640);
const STRIP: Area = Area { x: 244, y: 524, width: 716, height: 60 };
const BOB: u32 = 7;

fn after(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn key(code: KeyCode) -> Happens {
    Happens::Key { key: KeyEvent::new(code, KeyModifiers::NONE), again: false, own: true }
}

fn ctrl(letter: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL)
}

fn held(code: KeyCode) -> Happens {
    Happens::Key { key: KeyEvent::new(code, KeyModifiers::NONE), again: true, own: true }
}

fn typed(text: &str) -> Happens {
    Happens::Typed(Zeroizing::new(text.to_owned()))
}

fn files(chat: u32, name: &str, strip: Area) -> Option<FilesTo> {
    Some(FilesTo { chat, name: Zeroizing::new(name.to_owned()), strip })
}

fn picture(number: u32, files: Option<FilesTo>) -> Picture {
    let shapes = vec![Shape::Cursor { x: 300, y: 600, height: 20 }];
    Picture { number, width: SIZE.0, height: SIZE.1, shapes, files, alone: None }
}

fn file(id: Id) -> Happens {
    Happens::Told(WindowGets::File {
        id,
        name: "table.jpg".into(),
        size: 5 << 20,
        look: Look::Cleaned(Kind::Jpeg, 2_202_010),
        agreed: false,
    })
}

/// A desk, and a clock that only the test moves. It paints as the window does: at once.
struct Room {
    desk: Desk,
    now: Instant,
}

impl Room {
    /// Bob's chat is on the screen, and the window in front.
    fn new() -> Room {
        let mut room = Room { desk: Desk::new(), now: Instant::now() };
        room.does(Happens::Sized { width: SIZE.0, height: SIZE.1 });
        room.does(Happens::Front(true));
        room.show(1, files(BOB, "Bob", STRIP));
        room
    }

    /// All that it does about this, but for painting.
    fn does(&mut self, what: Happens) -> Vec<Does> {
        let mut all = Vec::new();
        let mut next = Some(what);
        while let Some(what) = next.take() {
            for does in self.desk.happens(what, self.now) {
                match does {
                    Does::Paint => next = Some(Happens::Painted),
                    other => all.push(other),
                }
            }
        }
        all
    }

    fn show(&mut self, number: u32, files: Option<FilesTo>) -> Vec<Does> {
        self.does(Happens::Said(ToWindow::Show(picture(number, files))))
    }

    /// Let time pass, and wake the desk when it asked for it.
    fn wait(&mut self, ms: u64) {
        let until = self.now + after(ms);
        let mut woken = 0;
        while let Some(at) = self.desk.wake_at().filter(|at| *at <= until) {
            self.now = self.now.max(at);
            self.does(Happens::Time);
            woken += 1;
            assert!(woken < 10, "it never sleeps");
        }
        self.now = until;
    }

    fn mouse(&mut self, what: Pointer, (x, y): (i16, i16)) -> Vec<Does> {
        self.does(Happens::Pointer { what, x, y, own: true })
    }

    fn click(&mut self, at: (i16, i16)) -> Vec<Does> {
        let mut does = self.mouse(Pointer::Pressed, at);
        does.extend(self.mouse(Pointer::Released, at));
        does
    }

    /// The question about this file is on the screen since now.
    fn asked(id: Id) -> Room {
        let mut room = Room::new();
        room.click((260, 610));
        assert_eq!(room.does(Happens::Said(ToWindow::PickFile)), [Does::Ask(WindowAsks::Pick)]);
        room.mouse(Pointer::Left, (0, 0));
        assert_eq!(room.does(file(id)), []);
        room
    }

    fn at(&self, press: Press) -> (i16, i16) {
        let laid = self.desk.laid().expect("nothing is on top");
        let (area, _) = laid.buttons.iter().find(|(_, one)| *one == press).expect("no such button");
        (area.x + 3, area.y + 3)
    }

    fn words(&self) -> String {
        words(&self.desk.picture().expect("no picture").shapes)
    }
}

fn words(shapes: &[Shape]) -> String {
    let all: Vec<&str> =
        shapes.iter().filter_map(|shape| if let Shape::Text { text, .. } = shape { Some(&***text) } else { None }).collect();
    all.join(" ")
}

fn sent(id: Id) -> Vec<Does> {
    vec![Does::Ask(WindowAsks::Send { id, chat: BOB })]
}

fn left(id: Id) -> Vec<Does> {
    vec![Does::Ask(WindowAsks::Leave { id })]
}

#[test]
fn what_happens_goes_to_the_part_with_the_keys_and_a_picture_is_said_to_be_shown_once() {
    let mut desk = Desk::new();
    let now = Instant::now();
    assert_eq!(desk.picture(), None);
    let size = |width, height| Does::Send(FromWindow::Size { width, height });
    assert_eq!(desk.happens(Happens::Sized { width: 0, height: 0 }, now), []);
    assert_eq!(desk.happens(Happens::Sized { width: u16::MAX, height: 9 }, now), [size(MAX_SIDE, 9), Does::Paint]);
    assert_eq!(desk.happens(Happens::Painted, now), [], "there is no picture yet");
    assert_eq!(desk.happens(Happens::Said(ToWindow::Show(picture(4, None))), now), [Does::Paint]);
    assert_eq!(desk.happens(Happens::Said(ToWindow::Show(picture(5, None))), now), [Does::Paint]);
    assert_eq!(desk.happens(Happens::Painted, now), [Does::Send(FromWindow::Shown(5))]);
    assert_eq!(desk.happens(Happens::Painted, now), []);
    assert_eq!(desk.picture(), Some(picture(5, None)));
    assert_eq!(desk.happens(Happens::Said(ToWindow::Alive), now), [Does::Send(FromWindow::Alive)]);

    let mut room = Room::new();
    assert_eq!(room.does(key(KeyCode::Tab)), [Does::Send(FromWindow::Key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)))]);
    assert_eq!(room.does(held(KeyCode::Backspace)).len(), 1, "a held key goes on");
    assert_eq!(room.mouse(Pointer::Wheel(60), (5, 6)), [Does::Send(FromWindow::Pointer { what: Pointer::Wheel(60), x: 5, y: 6 })]);
    let copy = Zeroizing::new("chatty3.k9f2".to_owned());
    assert_eq!(room.does(Happens::Said(ToWindow::Copy(copy.clone()))), [Does::Copy(copy)]);
    assert_eq!(room.does(Happens::Close), [Does::Send(FromWindow::Closed), Does::End]);
}

#[test]
fn nothing_is_sent_that_the_other_end_would_refuse() {
    let mut room = Room::new();
    assert_eq!(room.does(typed("")), []);
    assert_eq!(room.does(typed("\r\u{1b}\u{7f}")), []);
    let long = "ž".repeat(MAX_TYPED);
    let mut whole = String::new();
    for does in room.does(typed(&format!("a\n{long}"))) {
        let Does::Send(FromWindow::Typed(text)) = does else { panic!("{does:?}") };
        assert!((1..=MAX_TYPED).contains(&text.len()));
        whole.push_str(&text);
    }
    assert_eq!(whole, format!("a{long}"));
    assert_eq!(room.does(key(KeyCode::Char('\u{1}'))), []);
    assert_eq!(room.does(key(KeyCode::F(25))), []);
    assert_eq!(room.does(key(KeyCode::F(24))).len(), 1);

    let paste = |long: usize| Happens::Pasted(Zeroizing::new("a".repeat(long)));
    assert_eq!(room.does(paste(0)), []);
    assert_eq!(room.does(paste(MAX_CLIPBOARD)).len(), 1);
    assert_eq!(room.does(paste(MAX_CLIPBOARD + 1)), []);
    assert!(room.words().contains("too long to paste"));
    // It goes by itself.
    room.wait(NOTED.as_millis() as u64);
    assert_eq!((room.words(), room.desk.wake_at()), (String::new(), None));
}

#[test]
fn a_file_is_picked_only_right_after_a_click_or_key_and_only_once_for_it() {
    let pick = || Happens::Said(ToWindow::PickFile);
    let mut room = Room::new();
    assert_eq!(room.does(pick()), [], "nobody clicked");
    room.mouse(Pointer::Moved, (3, 3));
    room.mouse(Pointer::Wheel(3), (3, 3));
    room.does(held(KeyCode::Enter));
    assert_eq!(room.does(pick()), [], "that is no click");
    room.click((3, 3));
    room.wait(1001);
    assert_eq!(room.does(pick()), [], "too late");
    room.does(key(KeyCode::Enter));
    room.wait(1000);
    assert_eq!(room.does(pick()), [Does::Ask(WindowAsks::Pick)]);
    room.click((3, 3));
    assert_eq!(room.does(pick()), [], "one is being picked");
    assert_eq!(room.does(Happens::Told(WindowGets::Nothing)), []);
    room.wait(1001);
    assert_eq!(room.does(pick()), []);
    room.click((3, 3));
    assert_eq!(room.does(pick()), [Does::Ask(WindowAsks::Pick)], "and again, for the same picture");
    room.does(Happens::Told(WindowGets::Nothing));
    assert_eq!(room.does(pick()), [], "one click opens one");

    room.show(2, None);
    room.click((3, 3));
    assert_eq!(room.does(pick()), [], "there is nobody to send it to");
}

#[test]
fn enter_or_a_click_sends_the_file_once_the_question_was_there_long_enough() {
    for by_mouse in [false, true] {
        let mut room = Room::asked(3);
        assert!(room.words().contains("Send table.jpg to Bob? 2.1 MB. Place, date and camera are removed."), "{}", room.words());
        let yes = room.at(Press::Yes);
        let answer = |room: &mut Room| if by_mouse { room.click(yes) } else { room.does(key(KeyCode::Enter)) };
        assert_eq!(answer(&mut room), []);
        room.wait(499);
        assert_eq!(answer(&mut room), []);
        room.wait(1);
        assert_eq!(answer(&mut room), sent(3));
        assert_eq!(room.words(), "");
        assert_eq!(room.does(held(KeyCode::Enter)).len(), usize::from(by_mouse), "the Enter that said yes sends no message too");
        assert_eq!(room.does(key(KeyCode::Enter)).len(), 2);
    }
}

#[test]
fn the_launcher_hears_first_of_what_can_press_a_button_and_of_nothing_else() {
    let used = |does: Vec<Does>| {
        let at: Vec<_> = (0..does.len()).filter(|&i| does[i] == Does::Ask(WindowAsks::Used)).collect();
        assert!(at.is_empty() || at == [0] && matches!(does[1], Does::Send(_)), "{does:?}");
        !at.is_empty()
    };
    let mut room = Room::new();
    assert!(!used(room.mouse(Pointer::Moved, (3, 3))) && !used(room.mouse(Pointer::Wheel(3), (3, 3))));
    assert!(!used(room.mouse(Pointer::Pressed, (3, 3))) && used(room.mouse(Pointer::Released, (3, 3))));
    assert!(used(room.does(key(KeyCode::Enter))) && !used(room.does(held(KeyCode::Enter))));
    assert!(used(room.does(typed(" "))) && !used(room.does(typed("a b"))) && !used(room.does(key(KeyCode::Tab))));
    // What answers the window's own question presses no button behind it.
    let mut room = Room::asked(3);
    room.wait(500);
    assert_eq!(room.click(room.at(Press::Yes)), sent(3));
    let mut room = Room::new();
    room.does(Happens::Said(ToWindow::Wipe));
    assert_eq!((room.does(key(KeyCode::Enter)), room.click((3, 3)), room.does(typed(" "))), (vec![], vec![], vec![]));
}

#[test]
fn a_yes_that_the_launcher_got_itself_counts_only_for_a_drop_that_is_still_waited_for() {
    let agreed = |id| Happens::Told(WindowGets::File { id, name: "table.jpg".into(), size: 1, look: Look::NoPhoto, agreed: true });
    let mut room = Room::new();
    assert_eq!(room.does(agreed(1)), left(1), "nobody waits for it");
    room.does(Happens::Dropped("/tmp/a".into()));
    room.show(2, files(8, "Mallory", STRIP));
    assert_eq!(room.does(agreed(2)), sent(2), "to whom it was dropped");
    room.does(Happens::Dropped("/tmp/a".into()));
    room.does(Happens::Said(ToWindow::Wipe));
    assert_eq!(room.does(agreed(3)), left(3));
    let mut room = Room::new();
    room.click((3, 3));
    room.does(Happens::Said(ToWindow::PickFile));
    assert_eq!(room.does(agreed(4)), [], "one that was picked is asked about here");
    assert!(room.words().contains("Send table.jpg"));
}

#[test]
fn the_time_starts_anew_whenever_the_question_was_not_in_sight_and_still() {
    let again: [fn(&mut Room); 6] = [
        |room| drop(room.does(Happens::Moved)),
        |room| drop((room.does(Happens::Front(false)), room.does(Happens::Front(true)))),
        |room| drop(room.does(Happens::Sized { width: 900, height: 600 })),
        |room| drop(room.does(typed("see you th"))),
        |room| drop(room.does(key(KeyCode::Backspace))),
        |room| drop(room.does(Happens::Pasted(Zeroizing::new("there".into())))),
    ];
    for (n, disturb) in again.into_iter().enumerate() {
        let mut room = Room::asked(3);
        room.wait(600);
        disturb(&mut room);
        assert_eq!(room.does(key(KeyCode::Enter)), [], "{n}");
        room.wait(500);
        assert_eq!(room.does(key(KeyCode::Enter)), sent(3), "{n}");
    }
    // Not in front, or never painted: never.
    let mut room = Room::asked(3);
    room.does(Happens::Front(false));
    room.wait(60_000);
    assert_eq!(room.does(key(KeyCode::Enter)), []);
    let mut room = Room::new();
    room.click((3, 3));
    room.does(Happens::Said(ToWindow::PickFile));
    assert_eq!(room.desk.happens(file(3), room.now), [Does::Paint]);
    room.wait(60_000);
    assert_eq!(room.does(key(KeyCode::Enter)), []);
}

#[test]
fn a_held_enter_and_a_click_begun_too_early_or_elsewhere_say_nothing() {
    let mut room = Room::asked(3);
    let yes = room.at(Press::Yes);
    room.mouse(Pointer::Pressed, yes);
    room.wait(2000);
    assert_eq!(room.does(held(KeyCode::Enter)), []);
    assert_eq!(room.mouse(Pointer::Released, yes), [], "it began too early");
    room.mouse(Pointer::Pressed, (300, 100));
    assert_eq!(room.mouse(Pointer::Released, yes), [Does::Send(FromWindow::Pointer { what: Pointer::Left, x: yes.0, y: yes.1 })]);
    let no = room.at(Press::No);
    room.mouse(Pointer::Pressed, no);
    assert_eq!(room.mouse(Pointer::Released, yes), []);
    // Begun on the question, ended on the picture: nobody's.
    room.mouse(Pointer::Pressed, yes);
    assert_eq!(room.mouse(Pointer::Released, (300, 100)), []);
    let release = KeyEvent { kind: KeyEventKind::Release, ..KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE) };
    assert_eq!(room.does(Happens::Key { key: release, again: false, own: true }), []);
    assert_eq!(room.click(yes), sent(3));
}

#[test]
fn cancel_esc_and_tab_say_no() {
    let mut room = Room::asked(3);
    assert_eq!(room.does(key(KeyCode::Esc)), left(3));
    let mut room = Room::asked(4);
    room.wait(500);
    assert_eq!(room.click(room.at(Press::No)), left(4));
    let mut room = Room::asked(5);
    room.does(key(KeyCode::Tab));
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Enter)), left(5));
    let mut room = Room::asked(6);
    assert_eq!(room.does(Happens::Close), [Does::Ask(WindowAsks::Leave { id: 6 }), Does::Send(FromWindow::Closed), Does::End]);
}

#[test]
fn the_question_keeps_its_chat_name_and_place_whatever_is_shown_meanwhile() {
    let mut room = Room::asked(3);
    let before = room.desk.laid().unwrap().area;
    assert_eq!(before, STRIP);
    // Another chat, whose picture draws over everything and wants the strip elsewhere.
    let mut other = picture(2, files(8, "Mallory", Area { x: 0, y: 0, width: 20, height: 9 }));
    other.shapes.push(Shape::Fill { area: Area { x: 0, y: 0, width: 960, height: 640 }, radius: [0; 4], color: colors::GROUND });
    let covers = other.shapes.len();
    assert_eq!(room.does(Happens::Said(ToWindow::Show(other))), [Does::Send(FromWindow::Shown(2))]);
    assert_eq!(room.desk.laid().unwrap().area, before);
    let shown = room.desk.picture().unwrap().shapes;
    assert!(words(&shown[covers - 1..]).contains("to Bob?"), "it lies on top");
    assert!(!shown.iter().any(|shape| matches!(shape, Shape::Cursor { .. })), "nothing typed goes to the chat now");
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Enter)), sent(3));
}

#[test]
fn a_file_goes_to_the_chat_on_the_screen_not_to_one_that_is_still_on_its_way_there() {
    let mut room = Room::new();
    room.click((3, 3));
    room.desk.happens(Happens::Said(ToWindow::Show(picture(2, files(8, "Mallory", STRIP)))), room.now);
    room.desk.happens(Happens::Said(ToWindow::PickFile), room.now);
    room.does(file(3));
    assert!(room.words().contains("to Bob?"));
}

#[test]
fn after_a_wipe_there_is_nothing_and_a_file_that_comes_then_is_left() {
    // While it is asked.
    let mut room = Room::asked(3);
    assert_eq!(room.does(Happens::Said(ToWindow::Wipe)), [Does::Ask(WindowAsks::Leave { id: 3 }), Does::Wipe]);
    assert_eq!((room.desk.picture(), room.desk.wake_at()), (None, None));
    // While it is picked.
    let mut room = Room::new();
    room.click((3, 3));
    room.does(Happens::Said(ToWindow::PickFile));
    assert_eq!(room.does(Happens::Said(ToWindow::Wipe)), [Does::Wipe]);
    room.show(2, files(BOB, "Bob", STRIP));
    room.click((3, 3));
    assert_eq!(room.does(Happens::Said(ToWindow::PickFile)), [], "the launcher is still busy with the last");
    assert_eq!(room.does(file(4)), left(4));
    assert_eq!(room.words(), "");
    room.click((3, 3));
    assert_eq!(room.does(Happens::Said(ToWindow::PickFile)), [Does::Ask(WindowAsks::Pick)]);
    // A refusal can name the file, too.
    room.does(Happens::Said(ToWindow::Wipe));
    room.show(3, None);
    room.does(Happens::Told(WindowGets::Refused { why: "diary.txt is empty".into() }));
    assert_eq!(room.words(), "");
    // And one that nobody asked for.
    assert_eq!(room.does(file(5)), left(5));
    let mut room = Room::asked(3);
    assert_eq!(room.does(file(9)), left(9));
    assert!(room.words().contains("table.jpg"), "the open question stays");
}

#[test]
fn keys_and_clicks_go_nowhere_while_it_is_wiped_but_for_locking_and_the_panic_key() {
    let mut room = Room::new();
    room.does(key(KeyCode::Enter));
    room.does(Happens::Said(ToWindow::Wipe));
    let urgent = |room: &mut Room| {
        for letter in ['l', 'X'] {
            for again in [false, true] {
                assert_eq!(room.does(Happens::Key { key: ctrl(letter), again, own: true }), [Does::Send(FromWindow::Key(ctrl(letter)))]);
            }
        }
    };
    assert_eq!(room.does(typed("hunter2")), []);
    assert_eq!(room.does(Happens::Pasted(Zeroizing::new("hunter2".into()))), []);
    assert_eq!(room.does(key(KeyCode::Enter)), []);
    assert_eq!(room.does(Happens::Dropped("/tmp/a".into())), []);
    assert_eq!(room.click((3, 3)), []);
    urgent(&mut room);
    // A key held since before does nothing on the page that comes, and what was clicked before opens nothing.
    room.does(key(KeyCode::Enter));
    room.does(Happens::Said(ToWindow::Wipe));
    room.show(2, files(BOB, "Bob", STRIP));
    assert_eq!(room.does(held(KeyCode::Enter)), []);
    assert_eq!(room.does(Happens::Said(ToWindow::PickFile)), []);
    assert_eq!(room.does(typed("a")).len(), 1);
    urgent(&mut Room::asked(3));
    // AltGr is Ctrl and Alt at once.
    let altgr = KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL | KeyModifiers::ALT);
    assert_eq!(Room::asked(3).does(Happens::Key { key: altgr, again: false, own: true }), []);
}

#[test]
fn a_dropped_file_is_asked_about_too_one_at_a_time_and_only_where_it_can_go() {
    let drop = || Happens::Dropped("/tmp/table.jpg".into());
    let mut room = Room::new();
    assert_eq!(room.does(drop()), [Does::Ask(WindowAsks::Dropped { path: "/tmp/table.jpg".into(), to: "Bob".into() })]);
    assert_eq!(room.does(drop()), []);
    assert!(room.words().contains("One file at a time."));
    room.does(file(3));
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Enter)), left(3), "Enter alone says no");
    room.does(drop());
    room.does(file(4));
    room.wait(500);
    room.does(key(KeyCode::Right));
    assert_eq!(room.does(key(KeyCode::Enter)), sent(4));
    room.does(drop());
    room.does(Happens::Told(WindowGets::Refused { why: "table.jpg can't be read".into() }));
    assert!(room.words().contains("can't be read"));
    room.show(2, None);
    assert_eq!(room.does(drop()), []);
    assert!(room.words().contains("Open a chat first"));
}

#[test]
fn a_file_goes_only_with_a_mouse_or_key_of_this_computer() {
    let made = |code| Happens::Key { key: KeyEvent::new(code, KeyModifiers::NONE), again: false, own: false };
    let mouse = |room: &mut Room, what, own| {
        let (x, y) = room.at(Press::Yes);
        room.does(Happens::Pointer { what, x, y, own })
    };
    let mut room = Room::new();
    assert_eq!(room.does(made(KeyCode::Enter)).len(), 2, "it may do all else");
    let mut room = Room::asked(3);
    room.wait(500);
    assert!(!room.words().contains("own mouse"));
    assert_eq!(room.does(made(KeyCode::Enter)), []);
    assert!(room.words().contains("Say yes with this computer's own mouse or keyboard."), "{}", room.words());
    for (down, up) in [(false, false), (false, true), (true, false)] {
        assert_eq!(mouse(&mut room, Pointer::Pressed, down), []);
        assert_eq!(mouse(&mut room, Pointer::Released, up), [], "{down} {up}");
    }
    assert_eq!(room.does(key(KeyCode::Enter)), sent(3));
    let mut room = Room::asked(4);
    assert_eq!(room.does(made(KeyCode::Esc)), left(4));
}

#[test]
fn a_warning_stays_until_it_is_closed_and_a_wipe_does_not_close_it() {
    let warn = |why: &str| Happens::Told(WindowGets::Warning { why: why.into() });
    let mut room = Room::new();
    for why in ["evil.dll was loaded", "evil.dll was loaded", "a debugger looked"] {
        room.does(warn(why));
    }
    assert!(room.words().contains("evil.dll was loaded 1 more"), "{}", room.words());
    let close = room.at(Press::Close);
    assert_eq!(room.click(close), []);
    assert!(room.words().contains("evil"), "too early");
    assert_eq!(room.does(key(KeyCode::Esc)).len(), 1, "not meant for it yet");
    assert_eq!(room.does(typed("a")).len(), 1, "it takes no keys from the chat");
    room.does(Happens::Said(ToWindow::Wipe));
    room.show(2, files(BOB, "Bob", STRIP));
    assert!(room.words().contains("evil"));
    room.wait(500);
    room.click(room.at(Press::Close));
    assert!(room.words().contains("a debugger looked"));
    assert_eq!(room.does(key(KeyCode::Esc)).len(), 1, "that one was not seen yet");
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Esc)), []);
    assert_eq!(room.words(), "");
    for n in 0..100 {
        room.does(warn(&format!("{n}")));
    }
    assert_eq!(room.desk.warnings.len(), MOST_WARNINGS);
}

#[test]
fn what_lies_over_the_picture_keeps_clicks_from_it() {
    let mut room = Room::new();
    room.does(Happens::Told(WindowGets::Warning { why: "evil.dll was loaded".into() }));
    let warning = room.desk.laid().unwrap().area;
    room.does(Happens::Dropped("/tmp/a".into()));
    room.does(Happens::Told(WindowGets::Refused { why: "a can't be read".into() }));
    let note = room.desk.noted().unwrap().area;
    assert!(note.y >= warning.y + warning.height as i16, "each can be read");
    let inside = |area: Area| (area.x + 2, area.y + 2);
    room.mouse(Pointer::Moved, (3, 3));
    assert_eq!(room.click(inside(warning)).len(), 1, "only that the mouse has left");
    assert_eq!(room.mouse(Pointer::Wheel(9), inside(note)), []);
    assert_eq!(room.click(inside(note))[..], [], "and a click takes that away");
    assert!(room.desk.noted().is_none());
    // Under a question the warning waits, and still covers what is behind it.
    room.does(Happens::Dropped("/tmp/a".into()));
    room.does(file(3));
    room.wait(500);
    assert_eq!(room.click(inside(warning)), []);
    assert!(room.words().contains("evil") && room.words().contains("table.jpg"));
}

#[test]
fn when_chatty_has_ended_the_window_says_why_until_it_is_closed() {
    let mut room = Room::asked(3);
    assert_eq!(room.does(Happens::Told(WindowGets::Over { why: "Tor could not start.".into() })), [Does::Wipe]);
    assert_eq!(room.words(), "Chatty has ended Tor could not start. Close");
    assert_eq!(room.does(key(KeyCode::Enter)), [], "nobody had time to read it");
    assert_eq!(room.show(2, None), []);
    assert_eq!(room.does(typed("a")), []);
    assert!(room.words().starts_with("Chatty has ended"));
    room.wait(500);
    assert_eq!(room.click(room.at(Press::Close)), [Does::End]);
    assert_eq!(room.does(key(KeyCode::Enter)), [Does::End]);
    assert_eq!(room.does(Happens::Close), [Does::End]);
}

#[test]
fn names_hide_nothing_and_push_nothing_out_of_sight() {
    let mut room = Room::new();
    let long = "Bob\u{202e}\n\u{2800}".to_owned() + &"b".repeat(4000);
    room.show(2, files(BOB, &long, STRIP));
    room.click((3, 3));
    room.does(Happens::Said(ToWindow::PickFile));
    let name = format!("photo\u{202e}gpj{}\u{200b}.exe", "x".repeat(230));
    room.does(Happens::Told(WindowGets::File { id: 3, name, size: 3, look: Look::Unreadable, agreed: false }));
    let words = room.words();
    assert!(words.starts_with("Send photo\u{fffd}gpjx"), "{words}");
    assert!(words.contains('…') && words.contains("\u{fffd}.exe to") && words.contains("Bob\u{fffd}\u{fffd}\u{fffd}b"), "{words}");
    assert!(words.contains("3 bytes. Place, date and camera can't be removed") && words.contains("Send as it is"), "{words}");
    assert!(!words.contains(['\u{202e}', '\u{2800}', '\n', '\u{200b}']));
    for look in [Look::NoPhoto, Look::TooLarge] {
        let about = About { who: "Bob", file: "a.pdf", size: 1, look: &look, not_so: false };
        let laid = notes::question(about, Place::of(STRIP, SIZE), SIZE, Lit::default()).unwrap();
        assert!(self::words(&laid.shapes).contains("Send as it is"));
    }
}

/// All of `inner` is in `outer`.
fn within(inner: Area, outer: Area) -> bool {
    let ends = |area: Area| (i32::from(area.x) + i32::from(area.width), i32::from(area.y) + i32::from(area.height));
    let ((right, bottom), (most_right, most_bottom)) = (ends(inner), ends(outer));
    inner.x >= outer.x && inner.y >= outer.y && right <= most_right && bottom <= most_bottom
}

#[test]
fn a_question_is_whole_in_every_window_wherever_it_was_wished_or_can_not_be_answered() {
    let ends = [i16::MIN, -1, 0, 300, 20_000, i16::MAX];
    let sides = [0, 1, 60, 716, u16::MAX];
    let mut wishes = vec![STRIP];
    for x in ends {
        for y in ends {
            wishes.extend(sides.map(|side| Area { x, y, width: side, height: side }));
        }
    }
    let windows = [(0, 0), (1, 1), (0, 640), (960, 0), (100, 100), (230, 300), (320, 200), (500, 90), (960, 640), (MAX_SIDE, MAX_SIDE)];
    let long = "a long name of a file, ".repeat(10) + ".jpeg";
    let mut asked = 0;
    for window in windows {
        let whole = Area { x: 0, y: 0, width: window.0, height: window.1 };
        for look in [Look::Cleaned(Kind::Jpeg, 9), Look::TooLarge] {
            for (who, file) in [("Bob", "a.jpg"), ("Friends from the climbing hall and the café", &long)] {
                for wish in &wishes {
                    let about = About { who, file, size: 1 << 30, look: &look, not_so: false };
                    let Some(laid) = notes::question(about, Place::of(*wish, SIZE), window, Lit::default()) else {
                        assert!(window.0 < 320 || window.1 < 200, "{window:?} is large enough");
                        continue;
                    };
                    asked += 1;
                    assert!(within(laid.area, whole), "{window:?} {wish:?} {:?}", laid.area);
                    assert_eq!(laid.buttons.len(), 2);
                    for (button, _) in &laid.buttons {
                        assert!(within(*button, laid.area), "{window:?} {wish:?}");
                    }
                    for shape in &laid.shapes {
                        let Shape::Text { x, y, size, weight, text, .. } = shape else { continue };
                        let wide = text::width(text.trim_end(), *size, *weight);
                        let line = Area { x: *x, y: *y - i16::from(*size), width: wide, height: u16::from(*size) + 3 };
                        assert!(within(line, laid.area), "{window:?} {wish:?}: {}", **text);
                        if *weight == Weight::Regular || laid.buttons.iter().any(|(button, _)| within(line, *button)) {
                            continue;
                        }
                        let clash = |button: &Area| button.holds(x + wide as i16, *y);
                        assert!(!laid.buttons.iter().any(|(button, _)| clash(button)), "words under a button: {}", **text);
                    }
                }
            }
        }
    }
    assert!(asked > 1000);
}

#[test]
fn every_size_of_window_can_be_drawn_and_a_question_too_large_for_it_only_be_left() {
    for (width, height) in [(0, 0), (1, 1), (30, 30), (200, 50), (320, 40), (960, 30), (MAX_SIDE, MAX_SIDE)] {
        let mut room = Room::asked(3);
        room.does(Happens::Told(WindowGets::Warning { why: "evil.dll was loaded ".repeat(40) }));
        room.does(Happens::Told(WindowGets::Refused { why: "no ".repeat(300) }));
        room.does(Happens::Sized { width, height });
        room.wait(2000);
        let small = room.desk.question(Lit::default()).is_none();
        assert_eq!(small, width < MAX_SIDE);
        let enter = room.does(key(KeyCode::Enter));
        if small {
            assert_eq!(enter, []);
            assert_eq!(room.does(key(KeyCode::Esc)), left(3));
        } else {
            assert_eq!(enter, sent(3));
        }
        room.desk.picture().unwrap();
        room.does(Happens::Told(WindowGets::Over { why: "It ended. ".repeat(90) }));
        room.wait(500);
        room.desk.picture().unwrap();
        assert_eq!(room.does(key(KeyCode::Enter)), [Does::End]);
    }
    // Made larger again, it is asked as before.
    let mut room = Room::asked(3);
    room.does(Happens::Sized { width: 100, height: 100 });
    assert!(room.words().starts_with("Make the"));
    room.does(Happens::Sized { width: SIZE.0, height: SIZE.1 });
    assert_eq!(room.desk.laid().unwrap().area, STRIP);
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Enter)), sent(3));
}

#[test]
fn a_button_looks_as_if_it_can_be_used_only_when_it_can() {
    let mut room = Room::asked(3);
    let lit = |room: &Room| {
        let (x, y) = room.at(Press::Yes);
        let blue = |shape: &Shape| matches!(shape, Shape::Fill { area, color: colors::YOU_WORD, .. } if area.holds(x, y));
        room.desk.picture().unwrap().shapes.iter().any(blue)
    };
    assert!(!lit(&room));
    room.wait(500);
    assert!(lit(&room));
    room.does(Happens::Front(false));
    assert!(!lit(&room));
    room.does(Happens::Front(true));
    room.wait(500);
    assert!(lit(&room));
}

#[test]
fn picking_a_file_is_not_leaving_the_window() {
    let front = |front| Does::Send(FromWindow::Front(front));
    let picking = || {
        let mut room = Room::new();
        room.click((3, 3));
        room.does(Happens::Said(ToWindow::PickFile));
        assert_eq!(room.does(Happens::Front(false)), []);
        room.wait(60_000);
        room
    };
    let mut room = picking();
    room.does(file(3));
    room.wait(999);
    assert_eq!(room.does(Happens::Front(true)), []);
    assert_eq!(room.desk.wake_at(), Some(room.now + SETTLED));
    room.wait(500);
    assert_eq!(room.does(key(KeyCode::Enter)), sent(3));
    assert_eq!(room.does(Happens::Front(false)), [front(false)]);
    assert_eq!(room.does(Happens::Front(true)), [front(true)]);
    // It never came back: that is told after all, once.
    let mut room = picking();
    room.does(Happens::Told(WindowGets::Nothing));
    room.now = room.desk.wake_at().unwrap();
    assert_eq!(room.does(Happens::Time), [front(false)]);
    assert_eq!(room.desk.wake_at(), None);
    assert_eq!(room.does(Happens::Front(true)), [front(true)]);
}
