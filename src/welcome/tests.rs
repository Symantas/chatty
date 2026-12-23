// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::*;
use crate::crypto::Identity;
use crate::keystore::Relay;
use std::sync::Mutex;

/// A host that does nothing but remember, and answers as told.
#[derive(Default)]
struct Stub {
    made: Mutex<Vec<(Option<(String, String)>, Allowed)>>,
    troubles: Mutex<Vec<Vec<Trouble>>>,
    /// Tor gave no address.
    no_address: bool,
    added: Mutex<Vec<String>>,
    /// The address saved for the friend, if there is one.
    saved: Option<Relay>,
    replaced: Mutex<Vec<Option<Relay>>>,
    copied: Mutex<Vec<String>>,
    /// What AltGr typed in the last passphrase.
    alt_gr: Mutex<String>,
    /// The recovery code, on a computer that has a keyring.
    recovery: Option<&'static str>,
    without: Mutex<bool>,
}

fn friend(name: &str) -> Invite {
    let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    Invite::new(name, &Identity::generate(), Relay::new(onion, 7878, Some([7; 32])).unwrap(), x25519_dalek::X25519_BASEPOINT_BYTES)
}

impl Host for Stub {
    fn name(&self, typed: &str) -> Result<String, String> {
        if typed.is_empty() {
            Err("Use letters.".into())
        } else {
            Ok(typed.to_lowercase())
        }
    }
    fn recovery(&self) -> Option<Zeroizing<String>> {
        self.recovery.map(|code| Zeroizing::new(code.to_owned()))
    }
    fn written(&self, typed: &str) -> Result<(), Trouble> {
        if Some(typed) == self.recovery {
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
        _: &dyn Fn(&str),
    ) -> Result<(Option<Me>, Vec<Trouble>), Trouble> {
        self.made.lock().unwrap().push((you.map(|(n, p)| (n, p.to_string())), allowed));
        let me = friend("alice");
        let mut troubles = self.troubles.lock().unwrap();
        let me = (!self.no_address).then(|| Me { key: me.key, code: me.encode() });
        Ok((me, if troubles.is_empty() { vec![] } else { troubles.remove(0) }))
    }
    fn check(&self, invite: &Invite) -> Result<Option<Relay>, Trouble> {
        if invite.username == "alice" {
            Err("That is your own code.".into())
        } else {
            Ok(self.saved.clone())
        }
    }
    fn add(&self, invite: &Invite, replacing: Option<&Relay>) -> Result<(), Trouble> {
        self.replaced.lock().unwrap().push(replacing.cloned());
        self.added.lock().unwrap().push(invite.username.clone());
        Ok(())
    }
    fn copy(&self, code: &str) -> bool {
        self.copied.lock().unwrap().push(code.to_owned());
        true
    }
    fn unlock(&self, passphrase: Typed) -> Result<(), Trouble> {
        *self.alt_gr.lock().unwrap() = passphrase.alt_gr.to_string();
        if *passphrase.text == "right one" || *passphrase.text == "right@1" {
            Ok(())
        } else {
            Err("wrong passphrase".into())
        }
    }
}

const ALLOWED: Allowed = Allowed { install: Some(true), watch: false };

fn pages(page: Page) -> (Pages, Arc<Stub>) {
    let host = Arc::new(Stub::default());
    let mut pages = Pages::new(host.clone(), page, false, ALLOWED);
    pages.motion.still = true;
    (pages, host)
}

fn press(pages: &mut Pages, code: KeyCode) {
    pages.key(KeyEvent::new(code, KeyModifiers::NONE));
    // what the host was asked is done before the next key
    let start = std::time::Instant::now();
    while pages.told.is_some() {
        assert!(start.elapsed() < Duration::from_secs(20), "the host never answered");
        if !pages.hear() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn type_in(pages: &mut Pages, text: &str) {
    text.chars().for_each(|c| press(pages, KeyCode::Char(c)));
}

/// The page as text, in a window without room for a ring.
fn shown(pages: &mut Pages, width: u16, height: u16) -> String {
    let mut buf = Buffer::empty(Rect::new(0, 0, width, height));
    pages.render(&mut buf, &Gallery::patient(), Ability { depth: Depth::Few, braille: true });
    (0..height).map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>().trim_end().to_owned()).collect::<Vec<_>>().join("\n")
}

#[test]
fn from_opening_chatty_to_chatting() {
    let (mut p, host) = pages(Page::Allow);
    let text = shown(&mut p, 80, 24);
    assert!(text.contains("Install for me") && text.contains("Watch for spy tools"), "{text}");
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "Alice");
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "a long passphrase");
    assert!(!shown(&mut p, 80, 24).contains("a long"), "a passphrase is never shown");
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "a long passphrase");
    press(&mut p, KeyCode::Enter);
    assert_eq!(*host.made.lock().unwrap(), vec![(Some(("alice".into(), "a long passphrase".into())), ALLOWED)]);
    assert!(p.secret.is_empty() && p.again.is_empty(), "wiped once used");
    // Your code is on the clipboard already.
    assert_eq!(p.page, Page::Friend);
    assert_eq!(*host.copied.lock().unwrap(), vec![p.me.as_ref().unwrap().code.clone()]);
    assert!(shown(&mut p, 80, 24).contains("copied"));
    // A code cut by lines, as a mail program does.
    let bob = friend("bob");
    let code = bob.encode();
    p.paste(Zeroizing::new(format!("  {}\n{}\n", &code[..40], &code[40..])));
    assert_eq!(p.page, Page::Compare);
    let text = shown(&mut p, 80, 24);
    assert!(text.contains("Call bob") && text.contains(&p.me.as_ref().unwrap().key.fingerprint()), "{text}");
    p.asked.later();
    press(&mut p, KeyCode::Right);
    press(&mut p, KeyCode::Enter);
    // The code is signed: its address needs no comparing.
    assert_eq!((p.page, host.added.lock().unwrap().clone()), (Page::Joined, vec!["bob".to_owned()]));
    press(&mut p, KeyCode::Enter);
    assert_eq!(p.end, Some(End::Done));
}

#[test]
fn enter_alone_never_says_that_numbers_match() {
    let (mut p, host) = pages(Page::Friend);
    p.me = Some(Me { key: *Identity::generate().public(), code: "chatty3.x".into() });
    p.paste(Zeroizing::new(friend("bob").encode()));
    p.asked.later();
    press(&mut p, KeyCode::Enter);
    assert!(host.added.lock().unwrap().is_empty());
    assert_eq!(p.page, Page::Friend);
    assert!(shown(&mut p, 80, 24).contains("bob was not added"));
    // your own code, and half a code, are refused with a reason
    p.paste(Zeroizing::new(friend("alice").encode()));
    assert!(p.page == Page::Friend && p.said.contains("own code"));
    press(&mut p, KeyCode::Esc);
    p.paste(Zeroizing::new("chatty3.abc".into()));
    assert!(p.page == Page::Friend && p.said.contains("not a whole code"));
    // one from before codes were signed says what to do
    p.go(Page::Friend);
    p.code.clear();
    p.paste(Zeroizing::new("chatty2.abc".into()));
    assert!(p.page == Page::Friend && p.said.contains("older Chatty") && p.said.contains("newest Chatty"), "{}", p.said);
}

#[test]
fn permissions_are_as_you_switch_them() {
    let (mut p, _) = pages(Page::Allow);
    // It starts on Continue; Enter does what is lit.
    press(&mut p, KeyCode::Up);
    press(&mut p, KeyCode::Enter);
    press(&mut p, KeyCode::Down);
    press(&mut p, KeyCode::Down); // around to the first
    press(&mut p, KeyCode::Char(' '));
    assert_eq!((p.page, p.allowed), (Page::Allow, Allowed { install: Some(false), watch: true }));
    // Installed already: not asked, and the rows still switch what they say.
    p.allowed = Allowed { install: None, watch: false };
    p.chosen = 0;
    press(&mut p, KeyCode::Char(' '));
    assert_eq!(p.allowed, Allowed { install: None, watch: true });
    assert!(!shown(&mut p, 80, 24).contains("Install for me"));
}

#[test]
fn a_passphrase_is_long_enough_and_typed_twice_the_same() {
    let (mut p, host) = pages(Page::You);
    press(&mut p, KeyCode::Enter);
    assert!(p.field == 0 && p.said == "Use letters.");
    type_in(&mut p, "al");
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "short");
    press(&mut p, KeyCode::Enter);
    assert!(p.field == 1 && p.said.contains("too easy to guess"));
    type_in(&mut p, "er than most lamps");
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "something else");
    press(&mut p, KeyCode::Enter);
    assert!(p.field == 1 && p.secret.is_empty() && p.said.contains("not the same"));
    assert!(host.made.lock().unwrap().is_empty());
}

#[test]
fn what_did_not_work_can_be_tried_again_or_left() {
    let (mut p, host) = pages(Page::Allow);
    p.known = true;
    host.troubles.lock().unwrap().extend([vec!["Tor is not installed.".to_owned()], vec!["Still not.".to_owned()]]);
    press(&mut p, KeyCode::Enter);
    assert_eq!(p.page, Page::Making);
    assert!(shown(&mut p, 80, 24).contains("Tor is not installed."));
    press(&mut p, KeyCode::Enter);
    assert!(shown(&mut p, 80, 24).contains("Still not."));
    assert!(host.made.lock().unwrap().iter().all(|(you, _)| you.is_none()), "the keys are not made again");
    press(&mut p, KeyCode::Right);
    press(&mut p, KeyCode::Enter);
    assert_eq!(p.page, Page::Friend);
    press(&mut p, KeyCode::Enter); // Not now
    assert_eq!(p.end, Some(End::Done));
}

#[test]
fn without_an_address_there_is_no_chat() {
    let host = Arc::new(Stub { no_address: true, ..Stub::default() });
    host.troubles.lock().unwrap().push(vec!["Tor is not installed.".to_owned()]);
    let mut p = Pages::new(host, Page::Allow, true, ALLOWED);
    p.motion.still = true;
    p.from_relay = true;
    assert!(shown(&mut p, 80, 24).contains("Swap new codes once"));
    press(&mut p, KeyCode::Enter);
    assert!(shown(&mut p, 80, 24).contains("Close Chatty"));
    press(&mut p, KeyCode::Right);
    press(&mut p, KeyCode::Enter);
    assert_eq!(p.end, Some(End::Left));
}

#[test]
fn unlocking_says_what_is_wrong_and_lets_you_try_again() {
    let (mut p, _) = pages(Page::Unlock);
    type_in(&mut p, "wrong one");
    press(&mut p, KeyCode::Enter);
    assert!(p.end.is_none() && p.secret.is_empty());
    assert!(shown(&mut p, 64, 22).contains("wrong passphrase"));
    type_in(&mut p, "right one");
    press(&mut p, KeyCode::Enter);
    assert_eq!(p.end, Some(End::Done));
}

#[test]
fn what_alt_gr_types_is_in_your_passphrase() {
    let (mut p, host) = pages(Page::Unlock);
    let alt_gr = |c| Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL | KeyModifiers::ALT));
    p.paste(Zeroizing::new("right".into()));
    p.take(vec![alt_gr('@')]);
    p.take(vec![alt_gr('1')]);
    press(&mut p, KeyCode::Enter);
    assert_eq!((p.end, host.alt_gr.lock().unwrap().as_str()), (Some(End::Done), "@1"));
}

#[test]
fn every_page_fits_the_smallest_window_and_others() {
    let bob = friend("a_name_as_long_as_names_can_be_32");
    for page in
        [Page::Allow, Page::You, Page::Recovery, Page::Making, Page::Friend, Page::Compare, Page::Address, Page::Joined, Page::Unlock]
    {
        for (width, height) in [SMALLEST, (80, 24), (120, 30), (200, 60)] {
            let (mut p, _) = pages(page);
            p.me = Some(Me { key: *Identity::generate().public(), code: friend("alice").encode() });
            p.friend = Some(bob.clone());
            p.replacing = Some(bob.inbox.clone());
            p.field = 2;
            p.recovery = Some(Zeroizing::new(CODE.into()));
            if page == Page::Making {
                p.troubles = vec!["Your address on Tor could not be made: Tor is not installed.".into()];
            }
            let text = shown(&mut p, width, height);
            let buttons = text
                .lines()
                .filter(|l| {
                    ["Continue", "Try again", "Not now", "Yes, it matches", "Use the new one", "Start chatting", "Open"]
                        .iter()
                        .any(|b| l.contains(b))
                })
                .count();
            assert!(buttons >= 1, "{page:?} at {width}x{height}:\n{text}");
            if page == Page::Allow {
                let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(words.contains("leaves this computer."), "the last permission is cut off at {width}x{height}:\n{text}");
            }
        }
    }
}

/// Every page as cells, for looking at (see `look::save`).
#[test]
fn draw_the_pages() {
    let Some(folder) = std::env::var_os("CHATTY_DRAW") else { return };
    let gallery = Gallery::patient();
    for page in
        [Page::Allow, Page::You, Page::Recovery, Page::Making, Page::Friend, Page::Compare, Page::Address, Page::Joined, Page::Unlock]
    {
        for (width, height) in [(120, 34), (120, 30), (80, 24)] {
            let (mut p, _) = pages(page);
            if !matches!(page, Page::Allow | Page::You) {
                p.me = Some(Me { key: *Identity::generate().public(), code: friend("alice").encode() });
            }
            p.friend = Some(friend("bob"));
            p.replacing = Some(friend("bob").inbox);
            p.name = "alice".chars().collect();
            p.field = usize::from(page != Page::Recovery);
            p.recovery = Some(Zeroizing::new(CODE.into()));
            p.secret.push_str("twelve chars");
            p.copied = Some(true);
            if page == Page::Making {
                p.busy = Some("Making your address on Tor".into());
            }
            let mut buf = Buffer::empty(Rect::new(0, 0, width, height));
            p.render(&mut buf, &gallery, Ability { depth: Depth::Full, braille: true });
            crate::look::save(&buf, &std::path::Path::new(&folder).join(format!("{page:?}-{width}x{height}.json")));
        }
    }
}

/// Click where `text` stands.
fn click(p: &mut Pages, text: &str) {
    let page = shown(p, 100, 34);
    let (row, line) = page.lines().enumerate().find(|(_, line)| line.contains(text)).unwrap_or_else(|| panic!("no {text} in\n{page}"));
    let column = line[..line.find(text).unwrap()].chars().count();
    p.mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: column as u16,
        row: row as u16,
        modifiers: KeyModifiers::NONE,
    });
    let start = std::time::Instant::now();
    while p.told.is_some() && start.elapsed() < Duration::from_secs(20) {
        p.hear();
    }
}

#[test]
fn the_mouse_can_do_all_of_it() {
    let (mut p, host) = pages(Page::Allow);
    click(&mut p, "Watch for spy tools");
    assert!(p.allowed.watch && p.page == Page::Allow);
    click(&mut p, "Continue");
    assert_eq!(p.page, Page::You);
    type_in(&mut p, "alice");
    click(&mut p, "Continue");
    type_in(&mut p, "a long passphrase");
    click(&mut p, "Continue");
    click(&mut p, "alice"); // back to the name
    assert!(p.field == 0 && p.again.is_empty());
    click(&mut p, "Continue");
    click(&mut p, "Continue");
    assert!(p.field == 1, "a passphrase is typed twice, or not at all");
    type_in(&mut p, "a long passphrase");
    click(&mut p, "Continue");
    type_in(&mut p, "a long passphrase");
    click(&mut p, "Continue");
    assert_eq!(p.page, Page::Friend);
    click(&mut p, "Copy my code again");
    assert_eq!(host.copied.lock().unwrap().len(), 2);
    p.paste(Zeroizing::new(friend("bob").encode()));
    click(&mut p, "Yes, it matches");
    assert_eq!(p.page, Page::Compare, "that click was meant for the page before");
    p.asked.later();
    click(&mut p, "Yes, it matches");
    click(&mut p, "Start chatting");
    assert_eq!((p.end, host.added.lock().unwrap().len()), (Some(End::Done), 1));
}

/// `text` as keys, all at once: how a paste arrives on Windows.
fn at_once(text: &str) -> Vec<Event> {
    let code = |c| match c {
        '\n' => KeyCode::Enter,
        '\t' => KeyCode::Tab,
        c => KeyCode::Char(c),
    };
    text.chars().map(|c| Event::Key(KeyEvent::new(code(c), KeyModifiers::NONE))).collect()
}

#[test]
fn nothing_that_comes_with_a_code_says_that_the_numbers_match() {
    let (mut p, host) = pages(Page::Friend);
    p.me = Some(Me { key: *Identity::generate().public(), code: "chatty3.x".into() });
    let code = friend("mallory").encode();
    // Tab moves to "Yes, it matches", and Enter would press it.
    for keys in ["\n", "\t\n", "\t\n\n"] {
        p.go(Page::Friend);
        p.take(at_once(&format!("{code}{keys}")));
        assert_eq!((p.page, p.chosen), (Page::Compare, 0));
        // The rest of a paste that stops on its way.
        p.take(at_once("\t\n"));
        p.take(vec![Event::Paste("\t\n".into())]);
        assert_eq!((p.page, p.chosen), (Page::Compare, 0));
    }
    // Ctrl-C always works, and later so does every key.
    p.asked.later();
    press(&mut p, KeyCode::Enter);
    assert!(p.page == Page::Friend && p.friend.is_none() && host.added.lock().unwrap().is_empty());
    p.take(at_once(&code));
    p.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert_eq!(p.end, Some(End::Left));
}

#[test]
fn a_pasted_name_is_only_the_first_line() {
    let (mut p, _) = pages(Page::You);
    p.take(at_once("\nalice\ta long passphrase\n"));
    assert_eq!(p.name.iter().collect::<String>(), "alice", "what follows is not shown as part of the name");
}

#[test]
fn a_page_s_lights_glide_and_come_to_rest() {
    let (mut p, _) = pages(Page::Allow);
    p.motion.still = false;
    let knob = |p: &Pages| p.motion.switches[0].at;
    shown(&mut p, 80, 24);
    assert!(!p.motion.step(0.016), "nothing moves by itself");
    press(&mut p, KeyCode::Down);
    press(&mut p, KeyCode::Enter);
    shown(&mut p, 80, 24);
    assert!(p.motion.step(0.03));
    assert!(knob(&p) > 0.0 && knob(&p) < 1.0);
    for _ in 0..100 {
        shown(&mut p, 80, 24);
        p.motion.step(0.016);
    }
    assert!(knob(&p) == 0.0 && !p.motion.step(0.016));
}

#[test]
fn a_new_address_is_taken_only_if_you_say_so() {
    let before = Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([9; 32])).unwrap();
    for (keys, replaced) in [(&[KeyCode::Enter][..], false), (&[KeyCode::Esc], false), (&[KeyCode::Right, KeyCode::Enter], true)] {
        let host = Arc::new(Stub { saved: Some(before.clone()), ..Stub::default() });
        let mut p = Pages::new(host.clone(), Page::Friend, true, ALLOWED);
        p.me = Some(Me { key: *Identity::generate().public(), code: friend("alice").encode() });
        p.motion.still = true;
        p.paste(Zeroizing::new(friend("bob").encode()));
        p.asked.later();
        press(&mut p, KeyCode::Right);
        press(&mut p, KeyCode::Enter);
        // Both are shown, here with what differs: the certificate.
        for (width, height) in [SMALLEST, (120, 30)] {
            let text = shown(&mut p, width, height);
            assert!(
                text.contains("new address") && text.contains("certificate 07070707") && text.contains("certificate 09090909"),
                "{text}"
            );
            assert!(text.split_whitespace().collect::<Vec<_>>().join(" ").contains("Keep the one you had then."), "{text}");
        }
        p.asked.later();
        keys.iter().for_each(|key| press(&mut p, *key));
        assert_eq!(*host.replaced.lock().unwrap(), if replaced { vec![Some(before.clone())] } else { vec![] });
        assert_eq!(p.page, if replaced { Page::Joined } else { Page::Friend });
        assert!(replaced || (p.friend.is_none() && p.replacing.is_none()));
    }
}

#[test]
fn a_name_and_a_passphrase_can_be_made_for_you() {
    let (mut p, host) = pages(Page::You);
    let control_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
    p.key(control_r);
    let first: String = p.name.iter().collect();
    click(&mut p, "Another name");
    let name: String = p.name.iter().collect();
    assert!(crate::protocol::valid_username(&name) && name != first && p.field == 0);
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, "abc");
    click(&mut p, "Make one for me");
    let made = p.offered.as_ref().unwrap().to_string();
    assert!(p.secret.is_empty() && shown(&mut p, 80, 24).contains(&made));
    p.said = crate::words::weakness("abc", "").unwrap();
    let text = shown(&mut p, SMALLEST.0, SMALLEST.1);
    assert!(text.contains(made.split(' ').next_back().unwrap()) && text.contains("Continue"), "{text}");
    type_in(&mut p, &made);
    press(&mut p, KeyCode::Enter);
    assert!(p.field == 2 && !shown(&mut p, 80, 24).contains(&made), "from paper, or from memory");
    type_in(&mut p, &made);
    press(&mut p, KeyCode::Enter);
    assert!(p.offered.is_none());
    assert_eq!(host.made.lock().unwrap()[0].0, Some((name, made)));
}

const CODE: &str = "008J-4CT4-ANK7-F24S-NAXW-SQFE-ZZKB-D3TP";

/// At the page with the recovery code, as someone who has just chosen a passphrase.
fn at_recovery() -> (Pages, Arc<Stub>) {
    let host = Arc::new(Stub { recovery: Some(CODE), ..Stub::default() });
    let mut p = Pages::new(host.clone(), Page::You, false, ALLOWED);
    p.motion.still = true;
    type_in(&mut p, "alice");
    press(&mut p, KeyCode::Enter);
    for _ in 0..2 {
        type_in(&mut p, "a long passphrase");
        press(&mut p, KeyCode::Enter);
    }
    assert_eq!(p.page, Page::Recovery);
    (p, host)
}

#[test]
fn no_key_is_made_before_the_recovery_code_was_typed_back() {
    let (mut p, host) = at_recovery();
    for (width, height) in [SMALLEST, (80, 24), (120, 34)] {
        let text = shown(&mut p, width, height);
        assert!(text.contains(&CODE[..19]) && text.contains(&CODE[20..]) && text.contains("shown only now."), "{text}");
    }
    press(&mut p, KeyCode::Enter);
    assert!(!shown(&mut p, 80, 24).contains(&CODE[..19]), "it is typed from the paper");
    type_in(&mut p, "008J");
    press(&mut p, KeyCode::Enter);
    assert!(shown(&mut p, 80, 24).contains("another code") && host.made.lock().unwrap().is_empty());
    press(&mut p, KeyCode::Esc);
    assert!(shown(&mut p, 80, 24).contains(&CODE[..19]));
    press(&mut p, KeyCode::Enter);
    type_in(&mut p, CODE);
    press(&mut p, KeyCode::Enter);
    assert_eq!(*host.made.lock().unwrap(), vec![(Some(("alice".into(), "a long passphrase".into())), ALLOWED)]);
    assert!(p.recovery.is_none() && p.code.is_empty() && !*host.without.lock().unwrap());
    assert_eq!(p.page, Page::Friend);
}

#[test]
fn a_key_can_be_made_without_a_recovery_code() {
    let (mut p, host) = at_recovery();
    click(&mut p, "Go without");
    let start = Instant::now();
    while p.told.is_some() && start.elapsed() < Duration::from_secs(20) {
        p.hear();
    }
    assert!(*host.without.lock().unwrap() && p.recovery.is_none());
    assert!(host.made.lock().unwrap()[0].0.is_some());
    assert_eq!(p.page, Page::Friend);
}
