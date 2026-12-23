// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;

use crate::chats::Conversation;
use crate::client::{ClientError, Contacts, Listener, LoginError, LoginFailure};
use crate::crypto::{Identity, PublicIdentity};
use crate::files::{FilePart, OutgoingFile, MAX_FILE_SIZE};
use crate::hosting::Address;
use crate::invite::Invite;
use crate::keystore::{KeyStore, Relay};
use crate::logging::{Level, Log};
use crate::screen::{chat_key, BoxFuture, Line, Screen, Style};

use super::*;
use crate::crypto::SCRYPT_LOG_N_MIN;
use crate::keystore::NullAnchor;

const PW: &[u8] = b"correct horse battery";

/// A store at `home` for alice: no keyring, the cheapest key derivation.
fn store_at(home: &Path) -> Arc<KeyStore> {
    Arc::new(KeyStore::with_anchor(home, Box::new(NullAnchor)).with_kdf_cost(SCRYPT_LOG_N_MIN))
}

fn alice(home: &Path) -> Arc<KeyStore> {
    let store = store_at(home);
    store.create("alice", PW).unwrap();
    store
}

/// Records what is shown; answers questions with `replies` (then "the user left").
#[derive(Default)]
struct Recording {
    lines: Mutex<Vec<Line>>,
    replies: Mutex<Vec<String>>,
}

impl Recording {
    fn texts(&self) -> Vec<String> {
        self.lines.lock().unwrap().iter().map(Line::text).collect()
    }

    fn last(&self) -> String {
        self.texts().last().cloned().unwrap_or_default()
    }

    fn reply(&self, answer: &str) {
        self.replies.lock().unwrap().push(answer.to_owned());
    }
}

impl Screen for Recording {
    fn show(&self, line: Line) {
        self.lines.lock().unwrap().push(line);
    }

    fn read_line(&self, _prompt: String) -> BoxFuture<'_, Option<String>> {
        let mut replies = self.replies.lock().unwrap();
        let answer = if replies.is_empty() { None } else { Some(replies.remove(0)) };
        Box::pin(async move { answer })
    }
}

#[derive(Default)]
struct FakeClient {
    /// (recipients, group, text)
    sent: Mutex<Vec<(Vec<String>, Option<String>, String)>>,
    files: Mutex<Vec<(String, String)>>,
    fail: Option<String>,
}

impl Messenger for FakeClient {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(async move {
            if let Some(fail) = &self.fail {
                return Err(ClientError(fail.clone()));
            }
            let group = conversation.group().map(str::to_owned);
            self.sent.lock().unwrap().push((conversation.recipients(), group, text.to_owned()));
            Ok(())
        })
    }

    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        _progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        self.files.lock().unwrap().push((conversation.to_string(), file.name.clone()));
        Box::pin(async { Ok(()) })
    }
}

struct Shell {
    _dir: tempfile::TempDir,
    store: Arc<KeyStore>,
    client: Arc<FakeClient>,
    screen: Arc<Recording>,
    shell: ChatShell,
}

impl Shell {
    /// alice's chat with contacts bob and carol, and the group friends of both.
    fn new() -> Shell {
        Self::with(FakeClient::default(), None, |shell| shell)
    }

    fn with(
        client: FakeClient,
        requests: Option<Arc<Mutex<Vec<(String, PublicIdentity)>>>>,
        configure: fn(ChatShell) -> ChatShell,
    ) -> Shell {
        let dir = tempfile::tempdir().unwrap();
        let store = alice(&dir.path().join("home"));
        for name in ["bob", "carol"] {
            store.add_contact(name, *Identity::generate().public()).unwrap();
        }
        store.create_group("friends", &["bob".into(), "carol".into()]).unwrap();
        let (client, screen) = (Arc::new(client), Arc::new(Recording::default()));
        let state = Arc::new(ChatState { store: store.clone(), current: Mutex::new(None), requests, linked: None });
        let shell = configure(ChatShell::new(client.clone(), state, screen.clone(), MAX_FILE_SIZE).with_clock(|| "12:00".into()));
        Shell { _dir: dir, store, client, screen, shell }
    }

    /// The relay runs in this chat: friends it turned away can be let in.
    fn hosting() -> Shell {
        Self::with(FakeClient::default(), Some(Arc::default()), |shell| shell)
    }

    fn feed(&mut self, lines: &[&str]) -> Vec<bool> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut results = vec![];
            for line in lines {
                results.push(self.shell.handle_line(line).await);
            }
            self.shell.close().await;
            results
        })
    }

    fn sent(&self) -> Vec<(Vec<String>, Option<String>, String)> {
        self.client.sent.lock().unwrap().clone()
    }

    fn waiting(&self) -> Vec<(String, PublicIdentity)> {
        self.shell.state.requests.as_ref().unwrap().lock().unwrap().clone()
    }

    fn knocks(&self, name: &str, key: PublicIdentity) {
        self.shell.state.requests.as_ref().unwrap().lock().unwrap().push((name.into(), key));
    }
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

// --- the chat shell -----------------------------------------------------------------

#[test]
fn shell_direct_message() {
    let mut sh = Shell::new();
    sh.feed(&["/msg bob hello there"]);
    assert_eq!(sh.sent(), vec![(names(&["bob"]), None, "hello there".into())]);
}

#[test]
fn shell_msg_goes_to_a_contact_or_a_group() {
    let mut sh = Shell::new();
    sh.feed(&["/msg friends hi all", "/msg bob just you"]);
    assert_eq!(
        sh.sent(),
        vec![(names(&["bob", "carol"]), Some("friends".into()), "hi all".into()), (names(&["bob"]), None, "just you".into()),]
    );
}

#[test]
fn a_name_that_two_have_is_nobody_s_until_you_say_which() {
    let mut sh = Shell::new();
    sh.store.create_group("dave", &["bob".into(), "carol".into()]).unwrap();
    sh.store.add_contact("dave", *Identity::generate().public()).unwrap(); // his name, so it cannot be refused
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("photo.png");
    std::fs::write(&file, b"png").unwrap();
    let file = file.display();
    sh.feed(&["/msg dave between us", "/to dave", "just text", &format!("/send dave {file}")]);
    assert!(sh.sent().is_empty() && sh.client.files.lock().unwrap().is_empty(), "a guess could send it to everyone");
    let told = sh.screen.texts().into_iter().filter(|line| line.contains("@dave for the contact, or [dave] for the group"));
    assert_eq!(told.count(), 3);
    sh.feed(&["/msg @dave between us", "/msg [dave] hi all", "/to [dave]", "both of you", "/to @dave", "you"]);
    let sent: Vec<_> = sh.sent().into_iter().map(|(to, _, text)| (to, text)).collect();
    let both = names(&["bob", "carol"]);
    let expected = [(names(&["dave"]), "between us"), (both.clone(), "hi all"), (both, "both of you"), (names(&["dave"]), "you")];
    assert_eq!(sent, expected.map(|(to, text)| (to, text.to_owned())));
    // Only one of them: any way to say it that fits.
    sh.feed(&["/msg [bob] x", "/msg @friends x", "/msg @bob y"]);
    assert_eq!(sh.sent().last().unwrap(), &(names(&["bob"]), None, "y".into()));
    assert_eq!(sh.sent().len(), 5);
}

#[test]
fn shell_to_sets_the_current_conversation() {
    let mut sh = Shell::new();
    sh.feed(&["just text"]);
    assert!(sh.sent().is_empty() && sh.screen.texts().iter().any(|l| l.contains("/to")));
    assert_eq!(sh.shell.prompt(), "> ");
    sh.feed(&["/to friends", "first"]);
    assert_eq!(sh.shell.prompt(), "to [friends]> ");
    sh.feed(&["/to bob", "second"]);
    assert_eq!(sh.shell.prompt(), "to bob> ");
    let sent: Vec<_> = sh.sent().into_iter().map(|(to, _, text)| (to, text)).collect();
    assert_eq!(sent, vec![(names(&["bob", "carol"]), "first".into()), (names(&["bob"]), "second".into())]);
}

#[test]
fn shell_unknown_target() {
    let mut sh = Shell::new();
    sh.feed(&["/to nobody", "/msg nogroup hi"]);
    assert!(sh.sent().is_empty());
    assert_eq!(sh.screen.texts().iter().filter(|l| l.contains("unknown")).count(), 2);
}

#[test]
fn shell_verify_shows_both_fingerprints() {
    let mut sh = Shell::new();
    sh.feed(&["/verify bob"]);
    let text = sh.screen.texts().join("\n");
    assert!(text.contains(&sh.store.contact("bob").unwrap().unwrap().fingerprint()));
    assert!(text.contains(&sh.store.public_key().unwrap().fingerprint()));
}

#[test]
fn shell_fails_closed_when_the_store_is_tampered_with_mid_chat() {
    for line in ["/to bob", "/msg bob hi", "/msg friends hi", "/verify bob", "/contacts"] {
        let mut sh = Shell::new();
        let forged = *Identity::generate().public();
        crate::keystore::tests::swap_contact_key(&sh.store, "bob", forged); // swapped behind our back
        assert_eq!(sh.feed(&[line]), vec![true], "{line}: the chat goes on...");
        assert!(sh.sent().is_empty() && sh.shell.current().is_none(), "{line}: ...but nothing is trusted");
        let shown = sh.screen.texts();
        assert!(shown.iter().any(|t| t.contains("contact list") && t.contains("modified outside Chatty")), "{line}: {shown:?}");
        assert!(!shown.iter().any(|t| t.contains(&forged.fingerprint())), "{line}");
    }
}

#[test]
fn shell_client_errors_are_shown_not_raised() {
    let mut sh = Shell::with(FakeClient { fail: Some("bob is weird".into()), ..Default::default() }, None, |shell| shell);
    sh.feed(&["/msg bob hi"]);
    assert!(sh.screen.texts().iter().any(|l| l.contains("not sent: bob is weird")));
}

#[test]
fn shell_quit_and_help() {
    let mut sh = Shell::new();
    assert_eq!(sh.feed(&["/help", "/bogus", "", "/quit"]), vec![true, true, true, false]);
    let text = sh.screen.texts().join("\n");
    assert!(text.contains("/msg") && text.contains("/send") && text.contains("unknown command"));
}

#[test]
fn shell_commands_are_not_case_sensitive() {
    let mut sh = Shell::new();
    assert_eq!(sh.feed(&["/MSG bob hi", "/Quit"]), vec![true, false]);
    assert_eq!(sh.sent().len(), 1);
}

#[test]
fn shell_usage_errors() {
    let mut sh = Shell::new();
    sh.feed(&["/msg", "/msg bob", "/to", "/verify", "/send", "/remove", "/newgroup x", "/groupadd friends"]);
    assert!(sh.sent().is_empty());
    assert_eq!(sh.screen.texts().iter().filter(|l| l.contains("usage")).count(), 8);
}

#[test]
fn the_app_shows_what_you_send_and_the_plain_chat_does_not() {
    let mut sh = Shell::new();
    sh.feed(&["/msg bob hi"]);
    assert!(sh.screen.texts().is_empty());
    let mut sh = Shell::with(FakeClient::default(), None, |shell| shell.for_app(true));
    sh.feed(&["/msg friends hi all"]);
    let lines = sh.screen.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].text(), "[12:00] [friends] you: hi all");
    assert_eq!(lines[0].chat.as_deref(), Some(chat_key("friends", true).as_str()));
}

#[test]
fn greeting_with_one_contact_talks_to_them_right_away() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    store.add_contact("bob", *Identity::generate().public()).unwrap();
    let screen = Arc::new(Recording::default());
    let state = Arc::new(ChatState { store, current: Mutex::new(None), requests: None, linked: None });
    let shell = ChatShell::new(Arc::new(FakeClient::default()), state, screen.clone(), MAX_FILE_SIZE);
    shell.greet();
    assert_eq!(shell.prompt(), "to bob> ");
    assert!(screen.last().contains("talking to bob: just type"));
}

#[test]
fn greeting_with_no_contacts_shows_your_invite_code() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    let screen = Arc::new(Recording::default());
    let state = Arc::new(ChatState { store: store.clone(), current: Mutex::new(None), requests: None, linked: None });
    ChatShell::new(Arc::new(FakeClient::default()), state, screen.clone(), MAX_FILE_SIZE).greet();
    let text = screen.texts().join("\n");
    assert!(text.contains("no contacts yet") && text.contains("/add <code>"));
    let code = screen.texts().into_iter().find(|l| l.starts_with("chatty1.")).unwrap();
    assert_eq!(Invite::decode(&code).unwrap().key, store.public_key().unwrap());
}

#[test]
fn in_relay_free_mode_your_invite_carries_your_inbox_and_no_relay() {
    let mut sh = Shell::new();
    let inbox = Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([3; 32])).unwrap();
    sh.store.set_relay(Some(Relay::new("relay.example.org", 7878, None).unwrap())).unwrap();
    sh.store.set_direct(Some(inbox.clone())).unwrap();
    sh.feed(&["/invite"]);
    let code = sh.screen.texts().into_iter().find(|l| l.starts_with("chatty2.")).unwrap();
    let invite = Invite::decode(&code).unwrap();
    assert_eq!((invite.inbox(), invite.relay()), (Some(&inbox), None));
    assert_eq!(invite.key, sh.store.public_key().unwrap());
}

#[test]
fn greeting_with_several_contacts_says_how_to_pick() {
    let sh = Shell::new();
    sh.shell.greet();
    let text = sh.screen.texts().join("\n");
    assert!(text.contains("contacts: bob, carol, [friends]") && text.contains("/to <name>"));
    assert!(sh.shell.current().is_none());
}

#[test]
fn send_a_file_to_the_current_chat_or_to_someone_named() {
    let mut sh = Shell::new();
    let file = sh._dir.path().join("my notes.txt");
    std::fs::write(&file, b"hello").unwrap();
    let escaped = file.display().to_string().replace(' ', "\\ ");
    sh.feed(&[&format!("/send bob '{}'", file.display())]);
    let refused = sh.screen.last();
    assert!(refused.starts_with("* not sent:") && refused.contains("/send!"), "{refused}");
    assert!(sh.client.files.lock().unwrap().is_empty());
    sh.feed(&[&format!("/send! bob '{}'", file.display()), "/to friends", &format!("/send! {escaped}")]);
    assert_eq!(
        *sh.client.files.lock().unwrap(),
        vec![("bob".to_owned(), "file.txt".to_owned()), ("friends".to_owned(), "file.txt".to_owned())]
    );
    let text = sh.screen.texts().join("\n");
    assert!(
        text.contains("sending my notes.txt (5 bytes) to bob, NOT cleaned, as file.txt") && text.contains("sent my notes.txt to friends")
    );
}

#[test]
fn a_photo_is_sent_clean() {
    let mut sh = Shell::new();
    let file = sh._dir.path().join("Anna in Vilnius.png");
    std::fs::write(&file, crate::clean::tests::png_photo(6)).unwrap();
    sh.feed(&[&format!("/send bob {}", file.display())]);
    assert_eq!(*sh.client.files.lock().unwrap(), vec![("bob".to_owned(), "photo.png".to_owned())]);
    let text = sh.screen.texts().join("\n");
    assert!(text.contains("sending Anna in Vilnius.png (") && text.contains("to bob, cleaned, as photo.png;"), "{text}");
}

#[test]
fn send_says_what_is_wrong_with_the_file() {
    let mut sh = Shell::new();
    sh.feed(&["/send /no/such/file"]);
    assert!(sh.screen.last().contains("choose who to send it to first"));
    sh.feed(&["/send bob /no/such/file"]);
    assert!(sh.screen.last().starts_with("* not sent:"));
    assert!(sh.client.files.lock().unwrap().is_empty());
}

#[test]
fn add_a_friend_after_comparing_safety_numbers() {
    let mut sh = Shell::new();
    let dave = *Identity::generate().public();
    let code = Invite::new("dave", dave, None).encode();
    sh.screen.reply("no");
    sh.feed(&[&format!("/add {code}")]);
    assert!(sh.store.contact("dave").unwrap().is_none() && sh.screen.last() == "* dave not added");
    sh.screen.reply("yes");
    sh.feed(&[&format!("/add {code}")]);
    assert_eq!(sh.store.contact("dave").unwrap(), Some(dave));
    let text = sh.screen.texts().join("\n");
    assert!(text.contains(&dave.fingerprint()) && text.contains("talking to dave"));
    assert_eq!(sh.shell.prompt(), "to dave> ");
}

#[test]
fn add_saves_an_inbox_and_never_swaps_it_quietly() {
    let mut sh = Shell::new();
    let relay_before = sh.store.relay().unwrap();
    let dave = *Identity::generate().public();
    let inbox = |byte| Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([byte; 32])).unwrap();
    sh.screen.reply("yes");
    sh.feed(&[&format!("/add {}", Invite::with_inbox("dave", dave, inbox(1)).encode())]);
    assert_eq!(sh.store.inbox("dave").unwrap(), Some(inbox(1)));
    assert!(sh.screen.last().contains("saved their inbox"));
    // an inbox is never taken for a relay
    assert_eq!(sh.store.relay().unwrap(), relay_before);
    sh.feed(&[&format!("/add {}", Invite::with_inbox("dave", dave, inbox(2)).encode())]);
    assert_eq!(sh.store.inbox("dave").unwrap(), Some(inbox(1)));
    assert!(sh.screen.last().contains("you keep the one you had"), "{:?}", sh.screen.texts());
}

#[test]
fn add_refuses_your_own_code_and_bad_codes() {
    let mut sh = Shell::new();
    let own = Invite::new("alice", sh.store.public_key().unwrap(), None).encode();
    sh.feed(&[&format!("/add {own}")]);
    assert!(sh.screen.last().contains("your own invite code"));
    sh.feed(&["/add chatty1.garbage"]);
    assert!(sh.screen.last().starts_with("* not added:"));
}

#[test]
fn leaving_instead_of_answering_ends_the_chat() {
    let mut sh = Shell::new();
    let code = Invite::new("dave", *Identity::generate().public(), None).encode();
    assert_eq!(sh.feed(&[&format!("/add {code}")]), vec![false]);
    assert_eq!(sh.feed(&["/remove bob"]), vec![false]);
    assert!(sh.store.contact("bob").unwrap().is_some());
}

#[test]
fn a_chat_that_cannot_ask_says_to_use_a_terminal() {
    let mut sh = Shell::with(FakeClient::default(), None, ChatShell::without_questions);
    let code = Invite::new("dave", *Identity::generate().public(), None).encode();
    assert_eq!(sh.feed(&[&format!("/add {code}"), "/remove bob"]), vec![true, true]);
    let text = sh.screen.texts().join("\n");
    assert!(text.contains("'chatty add <code>' in a terminal") && text.contains("'chatty remove-contact bob' in a terminal"));
    assert!(sh.store.contact("dave").unwrap().is_none() && sh.store.contact("bob").unwrap().is_some());
}

#[test]
fn remove_a_contact_you_are_talking_to() {
    let mut sh = Shell::new();
    sh.screen.reply("no");
    sh.feed(&["/to bob", "/remove bob"]);
    assert!(sh.store.contact("bob").unwrap().is_some() && sh.screen.last() == "* kept bob");
    sh.screen.reply("yes");
    sh.feed(&["/remove bob"]);
    assert!(sh.store.contact("bob").unwrap().is_none() && sh.screen.last() == "* removed bob");
    assert!(sh.shell.current().is_none());
}

#[test]
fn groups_are_made_and_grown_from_the_chat() {
    let mut sh = Shell::new();
    sh.feed(&["/newgroup pair bob", "/to pair", "/groupadd pair carol", "hi both"]);
    assert_eq!(sh.sent(), vec![(names(&["bob", "carol"]), Some("pair".into()), "hi both".into())]);
    sh.feed(&["/newgroup bad nobody"]);
    assert!(sh.screen.last().starts_with("* no group made:"));
}

#[test]
fn contacts_lists_safety_numbers_and_groups() {
    let mut sh = Shell::new();
    sh.feed(&["/contacts"]);
    let text = sh.screen.texts().join("\n");
    assert!(text.contains(&sh.store.contact("carol").unwrap().unwrap().fingerprint()));
    assert!(text.contains("[friends] bob, carol"));
}

// --- letting friends in to your relay ---------------------------------------------------

#[test]
fn accept_lets_in_a_friend_who_asked_after_comparing_safety_numbers() {
    let mut sh = Shell::hosting();
    let dave = *Identity::generate().public();
    sh.knocks("dave", dave);
    sh.screen.reply("yes");
    sh.feed(&["/accept"]); // the only one waiting: no need to name them
    assert_eq!(sh.store.contact("dave").unwrap(), Some(dave));
    assert!(sh.waiting().is_empty());
    let text = sh.screen.texts().join("\n");
    assert!(text.contains(&dave.fingerprint()) && text.contains(&sh.store.public_key().unwrap().fingerprint()));
    assert!(text.contains("dave gets in at their next try"));
}

#[test]
fn accept_adds_nobody_unless_the_safety_numbers_match() {
    let mut sh = Shell::hosting();
    sh.knocks("dave", *Identity::generate().public());
    sh.screen.reply("no");
    sh.feed(&["/accept dave"]);
    assert!(sh.store.contact("dave").unwrap().is_none() && sh.waiting().len() == 1);
    assert_eq!(sh.screen.last(), "* dave not added");
}

#[test]
fn accept_never_replaces_the_key_of_a_contact() {
    let mut sh = Shell::hosting();
    let bob = sh.store.contact("bob").unwrap();
    sh.knocks("bob", *Identity::generate().public()); // someone else, calling themselves bob
    sh.screen.reply("yes");
    sh.feed(&["/accept bob"]);
    assert_eq!(sh.store.contact("bob").unwrap(), bob);
    assert!(sh.screen.last().contains("DIFFERENT key"));
    assert_eq!(*sh.screen.replies.lock().unwrap(), vec!["yes".to_owned()]); // never asked
}

#[test]
fn accept_says_who_is_waiting() {
    let mut sh = Shell::hosting();
    sh.feed(&["/accept"]);
    assert_eq!(sh.screen.last(), "* nobody is asking to join your relay right now");
    sh.knocks("dave", *Identity::generate().public());
    sh.knocks("erin", *Identity::generate().public());
    sh.feed(&["/accept", "/accept mallory"]);
    let texts = sh.screen.texts();
    assert!(texts[texts.len() - 2].contains("dave, erin") && texts[texts.len() - 1].contains("not asking to join"));
    let mut sh = Shell::new(); // the relay does not run in this chat
    sh.feed(&["/accept"]);
    assert!(sh.screen.last().contains("/add"));
}

#[test]
fn friends_who_ask_to_join_are_kept_for_accept_without_flooding_you() {
    let screen = Arc::new(Recording::default());
    let notices = RelayNotices::new(screen.clone());
    let (dave, other) = (*Identity::generate().public(), *Identity::generate().public());
    for _ in 0..50 {
        notices.knock("dave", dave);
    }
    assert_eq!(screen.texts(), vec!["* dave asks to join your relay. Call them, compare safety numbers, and let them in: /accept dave"]);
    notices.knock("dave", other); // the same name with another key: the latest is what /accept shows
    assert_eq!(*notices.requests.lock().unwrap(), vec![("dave".to_owned(), other)]);
    assert_eq!(screen.texts().len(), 1);
    let strangers = RelayNotices::MOST_REQUESTS + 50;
    for number in 0..strangers {
        notices.knock(&format!("x{number}"), other); // a different name each time
    }
    assert_eq!(screen.texts().len(), RelayNotices::MOST_PER_MINUTE + 1); // and one line for the rest
    assert_eq!(screen.last(), "* more people ask to join your relay; not all are shown. /accept lists them");
    notices.log(Level::Warning, "the disk is full"); // is not lost among them
    assert_eq!(screen.last(), "* your relay: the disk is full");
    let requests = notices.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), RelayNotices::MOST_REQUESTS);
    let last = format!("x{}", strangers - 1);
    assert_eq!(requests.last().unwrap().0, last);
    // A minute later:
    let long_ago = Instant::now().checked_sub(RelayNotices::REPEAT_AFTER + Duration::from_secs(1));
    if let Some(long_ago) = long_ago {
        notices.shown.lock().unwrap().iter_mut().for_each(|(_, at)| *at = long_ago);
        notices.knock(&last, *Identity::generate().public());
        assert!(screen.last().ends_with(&format!("/accept {last}")));
    }
}

#[cfg(unix)]
#[test]
fn the_chat_says_that_others_could_read_your_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    alice(dir.path());
    std::fs::set_permissions(dir.path().join("identity.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let (store, screen) = (store_at(dir.path()), Arc::new(Recording::default()));
    store.unlock(PW).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let noticing = tell_what_was_noticed(screen.clone(), store);
        let _ = tokio::time::timeout(Duration::from_millis(100), noticing).await;
    });
    let lines = screen.lines.lock().unwrap();
    assert!(lines.iter().any(|line| line.is_warning() && line.text().contains("mode 644")));
}

#[test]
fn the_relay_in_the_chat_shows_its_warnings_not_its_comings_and_goings() {
    let screen = Arc::new(Recording::default());
    let notices = RelayNotices::new(screen.clone());
    notices.log(Level::Info, "dave is online");
    notices.log(Level::Info, "login refused: dave is not a member of this relay");
    notices.log(Level::Warning, "slow client dropped");
    notices.log(Level::Error, "admitting nobody: your contact list cannot be trusted");
    assert_eq!(
        screen.texts(),
        vec!["* your relay: slow client dropped", "* WARNING: your relay: admitting nobody: your contact list cannot be trusted"]
    );
}

// --- what arrives ------------------------------------------------------------------------

fn listener(store: Arc<KeyStore>) -> (TerminalListener, Arc<Recording>) {
    let screen = Arc::new(Recording::default());
    let mut listener = TerminalListener::new(screen.clone(), store);
    listener.clock = || "12:00".into();
    (listener, screen)
}

#[test]
fn terminal_listener_formats_messages() {
    let sh = Shell::new();
    let (listener, screen) = listener(sh.store.clone());
    listener.on_message("bob", "hi", None);
    listener.on_message("bob", "hi all", Some("friends"));
    listener.on_notice("bob is not online");
    assert_eq!(screen.texts(), vec!["[12:00] bob: hi", "[12:00] [friends] bob: hi all", "* bob is not online"]);
    let lines = screen.lines.lock().unwrap().clone();
    assert_eq!(lines[0].chat.as_deref(), Some(chat_key("bob", false).as_str()));
    assert_eq!(lines[1].chat.as_deref(), Some(chat_key("friends", true).as_str()));
    assert!(lines[0].incoming && lines[0].parts.contains(&(Style::Sender, "bob".into())));
}

#[test]
fn terminal_listener_flags_unconfirmed_group_labels() {
    // The sender chooses the group label; only trust it if they are in *your* group.
    let sh = Shell::new();
    sh.store.add_contact("mallory", *Identity::generate().public()).unwrap();
    let (listener, screen) = listener(sh.store.clone());
    listener.on_message("mallory", "send money", Some("friends"));
    listener.on_message("mallory", "hi", Some("unknowngroup"));
    assert_eq!(
        screen.texts(),
        vec!["[12:00] [friends (unconfirmed)] mallory: send money", "[12:00] [unknowngroup (unconfirmed)] mallory: hi"]
    );
    let lines = screen.lines.lock().unwrap().clone();
    assert!(lines.iter().all(|l| l.chat.as_deref() == Some(chat_key("mallory", false).as_str())));
    assert!(lines.iter().all(|l| l.parts[1].0 == Style::Warning));
}

#[test]
fn terminal_listener_shows_where_a_received_file_was_saved() {
    let sh = Shell::new();
    let (listener, screen) = listener(sh.store.clone());
    let dir = sh._dir.path();
    listener.on_file("bob", "photo.jpg", 1258291, &dir.join("photo.jpg"), None);
    listener.on_file("bob", "notes.txt", 5, &dir.join("notes.txt"), Some("friends"));
    assert_eq!(
        screen.texts(),
        vec![
            format!("[12:00] bob sent photo.jpg (1.2 MB) → saved to {}", dir.join("photo.jpg").display()),
            format!("[12:00] [friends] bob sent notes.txt (5 bytes) → saved to {}", dir.join("notes.txt").display()),
        ]
    );
}

// --- contacts that follow the store ------------------------------------------------------

#[test]
fn live_contacts_follow_changes_made_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    let live = LiveContacts(store.clone());
    let bob = *Identity::generate().public();
    assert_eq!(live.get("bob"), None);
    let elsewhere = store_at(dir.path()); // e.g. another terminal
    elsewhere.unlock(PW).unwrap();
    elsewhere.add_contact("bob", bob).unwrap();
    assert_eq!(live.get("bob"), Some(bob));
    elsewhere.remove_contact("bob").unwrap();
    assert_eq!(live.get("bob"), None);
}

#[test]
fn live_contacts_and_members_fail_closed_on_a_tampered_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    let bob = *Identity::generate().public();
    store.add_contact("bob", bob).unwrap();
    let logged = Arc::new(Mutex::new(Vec::new()));
    let log: Log = {
        let logged = logged.clone();
        Arc::new(move |level, text: &str| logged.lock().unwrap().push((level, text.to_owned())))
    };
    let members = LiveMembers { store: store.clone(), log };
    assert_eq!(members.get("bob"), Some(bob));
    assert_eq!(members.get("alice"), Some(store.public_key().unwrap())); // the operator
    assert_eq!(members.get("mallory"), None);
    assert!(logged.lock().unwrap().is_empty());

    crate::keystore::tests::swap_contact_key(&store, "bob", *Identity::generate().public());
    assert_eq!(LiveContacts(store.clone()).get("bob"), None);
    assert_eq!(members.get("bob"), None);
    assert_eq!(members.get("alice"), None); // nobody, the operator included
    let logged = logged.lock().unwrap();
    assert!(logged.iter().all(|(level, text)| *level == Level::Error && text.starts_with("admitting nobody")));
    assert_eq!(logged.len(), 2);
}

// --- helpers -------------------------------------------------------------------------------

#[test]
fn load_members_reads_a_members_file() {
    let dir = tempfile::tempdir().unwrap();
    let bob = *Identity::generate().public();
    let path = dir.path().join("members.json");
    std::fs::write(&path, format!("{{\"bob\": \"{}\"}}", bob.hex())).unwrap();
    assert_eq!(load_members(&path).unwrap(), HashMap::from([("bob".to_owned(), bob)]));
}

#[test]
fn load_members_rejects_bad_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("members.json");
    for content in ["[]", r#"{"Bob": "00"}"#, r#"{"bob": "zz"}"#, r#"{"bob": 1}"#, "not json"] {
        std::fs::write(&path, content).unwrap();
        assert!(matches!(load_members(&path), Err(CliError::Message(_))), "{content}");
    }
    assert!(load_members(&dir.path().join("missing.json")).is_err());
}

#[test]
fn usernames_are_lowercased_and_checked() {
    assert_eq!(username_from("Alice").unwrap(), "alice");
    assert_eq!(username_from("bob_2").unwrap(), "bob_2");
    for bad in ["", "two words", "ąžuolas", &"x".repeat(33)] {
        let Err(CliError::Message(text)) = username_from(bad) else { panic!("{bad} accepted") };
        assert!(text.contains("does not work as a username"));
    }
}

#[test]
fn the_suggested_username_comes_from_the_login_name() {
    for (login, suggested) in [
        (Some("alice"), Some("alice")),
        (Some("Bob Smith"), Some("bob_smith")),
        (Some("Šarūnas"), Some("sarunas")),
        (Some("Žygimantas Ąžuolas"), Some("zygimantas_azuolas")),
        (Some("Jürgen Groß"), Some("jurgen_gros")),
        (Some("s\u{30c}aru\u{304}nas"), Some("sarunas")), // decomposed accents
        (Some("Иван"), None),
        (Some("j.doe-2"), Some("j_doe_2")),
        (Some("root"), None),
        (Some("___"), None),
        (None, None),
    ] {
        assert_eq!(suggested_username(login).as_deref(), suggested, "{login:?}");
    }
    assert_eq!(suggested_username(Some(&"x".repeat(40))).unwrap().len(), 32);
}

#[test]
fn typed_paths_as_terminals_paste_them() {
    let home = user_home();
    assert_eq!(typed_path("  /tmp/a b.txt "), PathBuf::from("/tmp/a b.txt"));
    assert_eq!(typed_path("'/tmp/a b.txt'"), PathBuf::from("/tmp/a b.txt"));
    assert_eq!(typed_path("\"/tmp/a b.txt\""), PathBuf::from("/tmp/a b.txt"));
    assert_eq!(typed_path("/tmp/a\\ b.txt"), PathBuf::from("/tmp/a b.txt"));
    assert_eq!(typed_path("~"), home);
    assert_eq!(typed_path("~/notes.txt"), PathBuf::from(format!("{}/notes.txt", home.display())));
    assert_eq!(typed_path("~bob/x"), PathBuf::from("~bob/x"));
    assert_eq!(typed_path("'"), PathBuf::from("'"));
}

#[test]
fn relay_names_and_ports_are_checked() {
    assert_eq!(relay_name("Relay.Example.org").unwrap(), "relay.example.org");
    assert!(relay_name("not a hostname").is_err());
    assert!(port_number("0").is_err() && port_number("65536").is_err());
    assert_eq!(port_number("7878").unwrap(), 7878);
    assert!(Cli::try_parse_from(["chatty", "serve", "--name", "not a hostname"]).is_err());
    assert!(Cli::try_parse_from(["chatty", "serve", "--name", "Relay.Example.org"]).is_ok());
}

#[test]
fn login_failures_come_with_advice() {
    for (kind, words) in
        [(LoginFailure::ConnectionRefused, "running"), (LoginFailure::PinMismatch, "certificate"), (LoginFailure::NotMember, "")]
    {
        let advice = login_advice(&LoginError { message: "x".into(), kind });
        assert!(advice.contains(words), "{advice}");
    }
}

#[test]
fn passphrases_from_scripts_are_bounded_and_never_reallocated() {
    let read = |input: &[u8]| read_secret_line(&mut std::io::Cursor::new(input.to_vec()));
    assert_eq!(read(b"correct horse\n").unwrap().as_str(), "correct horse");
    assert_eq!(read(b"windows line\r\nnext").unwrap().as_str(), "windows line");
    assert_eq!(read(b"no newline").unwrap().as_str(), "no newline");
    assert!(read(b"").is_err());
    let longest = "p".repeat(MAX_SECRET_BYTES);
    assert_eq!(read(format!("{longest}\r\n").as_bytes()).unwrap().as_str(), longest);
    assert_eq!(read(longest.as_bytes()).unwrap().as_str(), longest);
    for too_long in [format!("{longest}x"), format!("{longest}x\n"), "p".repeat(1 << 20)] {
        assert!(read(too_long.as_bytes()).is_err(), "{} bytes", too_long.len());
    }
    assert!(read(b"\xff\xfe\n").is_err());
    // The buffer was big enough from the start: it never moved.
    let secret = read(format!("{longest}\n").as_bytes()).unwrap();
    assert!(secret.capacity() >= MAX_SECRET_BYTES);
}

#[test]
fn typed_and_pasted_secrets_never_grow_their_buffer() {
    let mut secret = String::with_capacity(MAX_SECRET_BYTES);
    let start = secret.as_ptr();
    while push_secret(&mut secret, "é") {}
    assert!(secret.len() <= MAX_SECRET_BYTES && secret.len() >= MAX_SECRET_BYTES - 1);
    assert!(!push_secret(&mut secret, &"x".repeat(MAX_SECRET_BYTES)));
    assert_eq!(secret.as_ptr(), start, "reallocated");
}

#[test]
fn a_login_name_becomes_a_username_letter_by_letter() {
    for (login, name) in [("Dvořák", "dvorak"), ("Šarūnas", "sarunas"), ("Yücel", "yucel"), ("Ýmir", "ymir"), ("Ŵyn", "wyn")] {
        assert_eq!(suggested_username(Some(login)).as_deref(), Some(name));
    }
}

/// An address that only the router vouches for replaces a saved one only if you say so.
#[test]
fn a_new_address_nobody_could_check_is_asked_about() {
    let home = tempfile::tempdir().unwrap();
    let store = alice(home.path());
    let saved = Relay::new("84.15.1.2", 7777, None).unwrap();
    store.set_relay(Some(saved.clone())).unwrap();
    let address = |confirmed| Address { public: Some("84.15.9.9".into()), confirmed, ..Address::default() };
    let host = || store.relay().unwrap().unwrap().host;
    // No (or nobody there to ask): the saved one stays.
    assert_eq!(follow_address(&store, &saved, 7777, &address(false), |_| false).unwrap(), "84.15.1.2");
    assert_eq!(host(), "84.15.1.2");
    let asked = std::cell::RefCell::new(String::new());
    let yes = |question: &str| {
        *asked.borrow_mut() = question.to_owned();
        true
    };
    assert_eq!(follow_address(&store, &saved, 7777, &address(false), yes).unwrap(), "84.15.9.9");
    assert!(asked.borrow().contains("84.15.1.2") && asked.borrow().contains("84.15.9.9"));
    assert_eq!(host(), "84.15.9.9");
    // One that was checked is followed without a question.
    store.set_relay(Some(saved.clone())).unwrap();
    follow_address(&store, &saved, 7777, &address(true), |_| panic!("asked")).unwrap();
    assert_eq!(host(), "84.15.9.9");
}

/// What asks for your password must be a file that nobody else can change.
#[test]
#[cfg(unix)]
fn a_sudo_that_others_can_change_is_passed_over() {
    let dir = tempfile::tempdir().unwrap(); // under /tmp, where anyone can write
    std::fs::write(dir.path().join("sh"), "").unwrap();
    std::os::unix::fs::symlink(dir.path().join("sh"), dir.path().join("linked")).unwrap();
    let path = std::env::join_paths([dir.path(), Path::new("bin"), Path::new("/bin")]).unwrap();
    assert_eq!(root_tool("sh", &path), Some("/bin/sh".into()));
    assert_eq!(root_tool("linked", &path), None);
    assert_eq!(root_tool("sh", dir.path().as_os_str()), None);
}

/// Root runs, and keeps, only the program whose SHA-256 it was told.
#[test]
#[cfg(unix)]
fn root_runs_only_the_program_that_was_agreed_to() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let ran = dir.path().join("ran");
    let folder = dir.path().join("bin");
    let target = folder.join("chatty");
    // The same script, with a folder of the test's own, which it need not be root for.
    let script = COPY_AND_RUN.replace("/usr/local/bin", folder.to_str().unwrap()).replace("chown 0:0", "true");
    let program = |name: &str| format!("#!/bin/sh\necho {name} \"$@\" >>'{}'\n", ran.display());
    let copy = |input: &str, agreed: &str, to: &Path| {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", &script, "chatty", &hex::encode(crate::crypto::sha256(agreed.as_bytes()))])
            .arg(to)
            .args(["guard", "a b"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait().unwrap().success()
    };
    let files = || std::fs::read_dir(&folder).unwrap().count();
    let (good, evil) = (program("good"), program("evil"));
    assert_eq!(good.len(), evil.len());

    assert!(!copy(&evil, &good, &target) && !copy(&good[..good.len() - 1], &good, &target) && !copy("", &good, Path::new("")));
    assert!(!ran.exists() && files() == 0, "nothing ran, and nothing is left");
    assert!(copy(&good, &good, &target));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), good);
    assert!(!copy(&evil, &good, &target));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), good, "the one that was there stays");
    assert!(copy(&good, &good, Path::new("")));
    assert_eq!(files(), 1, "no copy is kept unless asked for");
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), "good guard a b\ngood guard a b\n");
}
