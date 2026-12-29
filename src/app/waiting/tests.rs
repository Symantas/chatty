// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::super::tests::app;
use super::*;
use crate::cli::Typed as Passphrase;

/// For the tests of the whole chat, which don't click.
impl ChatApp {
    pub(crate) fn ask(&self, act: Act) {
        let waits = matches!(act, Act::NewCode(_)); // (its page shows the code)
        self.state.lock().unwrap().send(act, waits, &self.typed);
    }

    /// What is in the box that you write in.
    pub(crate) fn boxed(&self) -> String {
        self.state.lock().unwrap().typed()
    }
}

fn to(name: &str) -> Conversation {
    Conversation::Direct(name.into())
}

/// A window with bob's chat open, and who may open it again.
fn bobs() -> (ChatApp, Identity) {
    let ((app, _), me) = (app(), Identity::generate());
    app.open_with(Arc::new(|_| Ok(())));
    app.unseal(&me).unwrap();
    let (typed, _) = mpsc::unbounded_channel();
    let mut state = app.state.lock().unwrap();
    state.own = Some(own::Own::new((960, 640)));
    state.select(Some(to("bob")), &typed);
    drop(state);
    (app, me)
}

#[test]
fn a_lock_empties_the_queue_but_keeps_messages_encrypted() {
    let (app, me) = bobs();
    let mut state = app.state.lock().unwrap();
    let state = &mut *state;
    state.waiting.write(&state.seal, 1, to("bob"), "a private message");
    let old = Passphrase { text: Zeroizing::new("the old one".to_owned()), ..Passphrase::default() };
    state.waiting.ask(2, Act::Passphrase(old, Zeroizing::new("the new one".to_owned())));
    state.waiting.ask(3, Act::Remove("bob".into()));
    state.waiting.ask(4, Act::CodeDropped);
    assert!(state.lock(""));
    assert!([2, 3].into_iter().all(|number| state.waiting.take(number).is_none()));
    assert!(matches!(state.waiting.take(4), Some(Act::CodeDropped)));
    assert!(state.waiting.holds(1) && state.waiting.text(&state.seal, 1).is_none());
    assert!(state.waiting.shown(&state.seal, Some("bob")).is_empty());
    state.unseal(&me).unwrap();
    assert_eq!(*state.waiting.text(&state.seal, 1).unwrap(), "a private message");
    assert_eq!(state.waiting.shown(&state.seal, Some("bob")), ["a private message"]);
    assert!(state.waiting.shown(&state.seal, Some("carol")).is_empty());
    assert!(matches!(state.waiting.take(1), Some(Act::Write(chat)) if chat == to("bob")));
}

#[test]
fn what_was_not_sent_goes_back_in_order_and_to_its_own_chat() {
    let (app, me) = bobs();
    let (typed, _) = mpsc::unbounded_channel();
    let mut state = app.state.lock().unwrap();
    let state = &mut *state;
    for (number, name, text) in [(1, "bob", "one"), (2, "bob", "two"), (3, "carol", "for carol")] {
        state.waiting.write(&state.seal, number, to(name), text);
    }
    state.typing("three");
    let refused = || Came::Refused("You are offline.".into());
    state.came(1, refused(), &typed);
    assert_eq!(state.typed(), "three", "one that came after it still waits");
    assert_eq!(state.waiting.shown(&state.seal, Some("bob")), ["one", "two"]);
    // It is not known what came of these until Chatty is locked.
    assert!(state.lock(""));
    state.came(2, refused(), &typed);
    state.came(3, refused(), &typed);
    state.unseal(&me).unwrap();
    assert_eq!(state.typed(), "one two three");
    assert_eq!(state.input.cursor, "one two three".len());
    assert_eq!(state.drafts[&Some("carol".into())].value(&state.seal), "for carol");
    assert!(state.waiting.shown(&state.seal, Some("bob")).is_empty() && !state.waiting.holds(1));
    let said = state.open_lines(Some("bob")).iter().filter(|line| line.text().contains("You are offline.")).count();
    assert_eq!(said, 2, "each says why");
}
