// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::app::Check;
use crate::chats::Conversation;
use crate::client::{ClientError, Contacts, Listener};
use crate::crypto::{Helper, Identity, Signer};
use crate::files::{FilePart, OutgoingFile, MAX_FILE_SIZE};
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

/// A friend's address on Tor, or your own; another for each `byte`.
fn inbox(byte: u8) -> Relay {
    Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([byte; 32])).unwrap()
}

fn alice(home: &Path) -> Arc<KeyStore> {
    let store = store_at(home);
    store.create("alice", PW).unwrap();
    store
}

/// Records what is shown; answers questions with `replies` (then "the user left"), and the page for your
/// passphrase with `passphrases` (then you cancel). None: no such page.
#[derive(Default)]
struct Recording {
    passphrases: Mutex<Option<Vec<&'static [u8]>>>,
    asked: Mutex<Vec<String>>,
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

    fn passphrase_for(&self, why: String, check: Check) -> BoxFuture<'_, Option<bool>> {
        self.asked.lock().unwrap().push(why);
        let tried = self.passphrases.lock().unwrap().take();
        let text = |typed: &[u8]| zeroize::Zeroizing::new(String::from_utf8(typed.to_vec()).unwrap());
        let right = |typed: &[u8]| check(Typed { text: text(typed), ..Typed::default() }).is_ok();
        let answer = tried.map(|tried| tried.into_iter().any(right));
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
        Self::with(FakeClient::default(), |shell| shell)
    }

    fn with(client: FakeClient, configure: fn(ChatShell) -> ChatShell) -> Shell {
        let dir = tempfile::tempdir().unwrap();
        let store = alice(&dir.path().join("home"));
        for name in ["bob", "carol"] {
            store.add_contact(name, *Identity::generate().public()).unwrap();
        }
        store.create_group("friends", &["bob".into(), "carol".into()]).unwrap();
        let (client, screen) = (Arc::new(client), Arc::new(Recording::default()));
        let state = Arc::new(ChatState { store: store.clone(), current: Mutex::new(None), linked: None });
        let shell = configure(ChatShell::new(client.clone(), state, screen.clone(), MAX_FILE_SIZE).with_clock(|| "12:00".into()));
        Shell { _dir: dir, store, client, screen, shell }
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
    let mut sh = Shell::with(FakeClient { fail: Some("bob is weird".into()), ..Default::default() }, |shell| shell);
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
    let mut sh = Shell::with(FakeClient::default(), |shell| shell.for_app(true));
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
    let state = Arc::new(ChatState { store, current: Mutex::new(None), linked: None });
    let shell = ChatShell::new(Arc::new(FakeClient::default()), state, screen.clone(), MAX_FILE_SIZE);
    shell.greet();
    assert_eq!(shell.prompt(), "to bob> ");
    assert!(screen.last().contains("talking to bob: just type"));
}

#[test]
fn greeting_with_no_contacts_shows_your_invite_code() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    store.set_direct(Some(inbox(3))).unwrap();
    let screen = Arc::new(Recording::default());
    let state = Arc::new(ChatState { store: store.clone(), current: Mutex::new(None), linked: None });
    ChatShell::new(Arc::new(FakeClient::default()), state, screen.clone(), MAX_FILE_SIZE).greet();
    let text = screen.texts().join("\n");
    assert!(text.contains("no contacts yet") && text.contains("/add <code>"));
    let code = screen.texts().into_iter().find(|l| l.starts_with("chatty3.")).unwrap();
    assert_eq!(Invite::decode(&code).unwrap().key, store.public_key().unwrap());
}

#[test]
fn your_invite_carries_your_inbox_and_never_an_old_relay() {
    let mut sh = Shell::new();
    let inbox = inbox(3);
    sh.store.set_relay(Some(Relay::new("relay.example.org", 7878, None).unwrap())).unwrap();
    sh.store.set_direct(Some(inbox.clone())).unwrap();
    sh.feed(&["/invite"]);
    let code = sh.screen.texts().into_iter().find(|l| l.starts_with("chatty3.")).unwrap();
    let invite = Invite::decode(&code).unwrap();
    assert_eq!(invite.inbox, inbox);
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
    let dave = Identity::generate();
    let code = code("dave", &dave, 1).encode();
    sh.screen.reply("no");
    sh.feed(&[&format!("/add {code}")]);
    assert!(sh.store.contact("dave").unwrap().is_none() && sh.screen.last() == "* dave not added");
    sh.screen.reply("yes");
    sh.feed(&[&format!("/add {code}")]);
    assert_eq!(sh.store.contact("dave").unwrap(), Some(*dave.public()));
    let text = sh.screen.texts().join("\n");
    assert!(text.contains(&dave.public().fingerprint()) && text.contains("talking to dave"));
    assert_eq!(sh.shell.prompt(), "to dave> ");
}

#[test]
fn add_saves_an_inbox_and_never_swaps_it_quietly() {
    let mut sh = Shell::new();
    let dave = Identity::generate();
    sh.screen.reply("yes");
    sh.feed(&[&format!("/add {}", code("dave", &dave, 1).encode())]);
    assert_eq!(sh.store.inbox("dave").unwrap(), Some(inbox(1)));
    let saved = sh.screen.texts().join("\n");
    assert!(saved.contains("saved dave's address") && saved.contains("only once both have added the other"), "{saved}");
    sh.feed(&[&format!("/add {}", code("dave", &dave, 2).encode())]);
    assert_eq!(sh.store.inbox("dave").unwrap(), Some(inbox(1)));
    assert!(sh.screen.last().contains("you keep the one you had"), "{:?}", sh.screen.texts());
}

#[test]
fn add_refuses_your_own_code_and_bad_codes() {
    let mut sh = Shell::new();
    sh.store.set_direct(Some(inbox(1))).unwrap();
    let own = sh.store.invite().unwrap().encode();
    sh.feed(&[&format!("/add {own}")]);
    assert!(sh.screen.last().contains("your own invite code"));
    sh.feed(&["/add chatty1.garbage"]);
    assert!(sh.screen.last().starts_with("* not added:"));
    for older in ["chatty1.AAAA", "chatty2.AAAA"] {
        sh.feed(&[&format!("/add {older}")]);
        assert!(sh.screen.last().contains("newest Chatty") && sh.screen.last().contains("starts with chatty3."), "{}", sh.screen.last());
    }
    // A real code, with another address put into it on its way: nothing is asked, and nothing saved.
    let mut forged = code("dave", &Identity::generate(), 1);
    forged.inbox = inbox(2);
    sh.screen.reply("yes");
    sh.feed(&[&format!("/add {}", forged.encode())]);
    assert!(sh.screen.last().contains("signature does not match") && sh.store.contact("dave").unwrap().is_none(), "{}", sh.screen.last());
    assert!(sh.store.relay().unwrap().is_none());
}

#[test]
fn leaving_instead_of_answering_ends_the_chat() {
    let mut sh = Shell::new();
    let code = code("dave", &Identity::generate(), 1).encode();
    assert_eq!(sh.feed(&[&format!("/add {code}")]), vec![false]);
    assert_eq!(sh.feed(&["/remove bob"]), vec![false]);
    assert!(sh.store.contact("bob").unwrap().is_some());
}

#[test]
fn a_chat_that_cannot_ask_says_to_use_a_terminal() {
    let mut sh = Shell::with(FakeClient::default(), ChatShell::without_questions);
    let code = code("dave", &Identity::generate(), 1).encode();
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
    assert!(sh.store.contact("bob").unwrap().is_none() && sh.screen.last().starts_with("* removed bob. "));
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

// --- finding each other ------------------------------------------------------------------

fn own_inbox() -> Relay {
    Relay::new(&(crate::tor_auth::base32(&[&[7; 34][..], &[3]].concat()) + ".onion"), 7878, Some([9; 32])).unwrap()
}

/// A friend's invite; `byte` makes the inbox.
fn code(name: &str, identity: &Identity, byte: u8) -> Invite {
    let client = crate::tor_auth::ClientSecret::new(|secret| *secret = [byte; 32]).public();
    Invite::new(name, identity, inbox(byte), client)
}

#[test]
fn only_contacts_can_find_you_and_only_while_the_list_can_be_trusted() {
    let sh = Shell::new();
    sh.store.set_direct(Some(own_inbox())).unwrap();
    let access = inbox::live_access(sh.store.clone());
    assert!(access().friends.is_empty(), "contacts from before there were keys have none");
    let dave = code("dave", &Identity::generate(), 1);
    sh.store.add_contact("dave", dave.key).unwrap();
    assert!(access().friends.is_empty());
    sh.store.set_address("dave", dave.inbox.clone(), dave.client).unwrap();
    let own = sh.store.invite().unwrap().client;
    let now = access();
    assert_eq!((now.friends.len(), now.friends.contains(&dave.client)), (1, true));
    assert!(now.inboxes.contains(&dave.inbox.host) && now.secret.as_ref().unwrap().public() == own);
    // Removed, in another terminal too, they are out the next time Tor's keeper asks.
    let elsewhere = store_at(&sh.store.home);
    elsewhere.unlock(PW).unwrap();
    elsewhere.remove_contact("dave").unwrap();
    assert!(access().friends.is_empty() && access().inboxes.is_empty());
    elsewhere.add_contact("dave", dave.key).unwrap();
    elsewhere.set_address("dave", dave.inbox, dave.client).unwrap();
    assert_eq!(access(), now);
    std::fs::write(sh.store.home.join("store.json"), "{}").unwrap();
    assert_eq!(access(), crate::tor_auth::Access::default(), "nobody");
}

#[test]
fn contacts_from_before_there_were_keys_are_named_once_and_need_only_new_codes() {
    let mut sh = Shell::new();
    sh.store.set_direct(Some(own_inbox())).unwrap();
    let said = swap_codes_with(&sh.store).unwrap();
    assert!(said.contains("bob, carol") && said.contains("chatty3.") && said.contains("safety numbers stay"), "{said}");
    // dave is a contact with an address, from 0.6. His new code is taken with no question: it is signed with the key you know.
    let dave = Identity::generate();
    sh.store.add_contact("dave", *dave.public()).unwrap();
    sh.store.set_inbox("dave", Some(inbox(1))).unwrap();
    assert!(swap_codes_with(&sh.store).unwrap().contains("bob, carol, dave"));
    sh.feed(&[&format!("/add {}", code("dave", &dave, 1).encode())]);
    assert_eq!(sh.store.snapshot().unwrap().clients["dave"], code("dave", &dave, 1).client);
    assert!(!swap_codes_with(&sh.store).unwrap().contains("dave"));
    for name in ["bob", "carol", "dave"] {
        sh.store.remove_contact(name).unwrap();
    }
    assert_eq!(swap_codes_with(&sh.store), None);
}

#[test]
fn warnings_of_your_inbox_do_not_flood_you() {
    let screen = Arc::new(Recording::default());
    let notices = InboxNotices::new(screen.clone());
    for _ in 0..50 {
        notices.log(Level::Warning, "the disk is full");
    }
    notices.log(Level::Info, "nothing you need to know");
    assert_eq!(screen.texts(), vec!["* your inbox: the disk is full"]);
    for number in 0..50 {
        notices.log(Level::Warning, &format!("trouble {number}"));
    }
    assert_eq!(screen.texts().len(), InboxNotices::MOST_PER_MINUTE + 1); // and one line for the rest
    assert_eq!(screen.last(), "* your inbox has more warnings; not all are shown");
    // A minute later:
    if let Some(long_ago) = Instant::now().checked_sub(InboxNotices::REPEAT_AFTER + Duration::from_secs(1)) {
        notices.shown.lock().unwrap().iter_mut().for_each(|(_, at)| *at = long_ago);
        notices.log(Level::Warning, "the disk is full");
        assert_eq!(screen.last(), "* your inbox: the disk is full");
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
fn the_inbox_shows_its_warnings_not_its_comings_and_goings() {
    let screen = Arc::new(Recording::default());
    let notices = InboxNotices::new(screen.clone());
    notices.log(Level::Info, "dave is online");
    notices.log(Level::Info, "login refused: dave is not a member of this relay");
    notices.log(Level::Warning, "slow client dropped");
    notices.log(Level::Error, "admitting nobody: your contact list cannot be trusted");
    assert_eq!(
        screen.texts(),
        vec!["* your inbox: slow client dropped", "* WARNING: your inbox: admitting nobody: your contact list cannot be trusted"]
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
    assert!(live.group("friends").is_empty());
    elsewhere.create_group("friends", &["bob".into()]).unwrap();
    assert_eq!(live.group("friends"), ["bob"]);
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
fn usernames_are_lowercased_and_checked() {
    assert_eq!(username_from("Alice").unwrap(), "alice");
    assert_eq!(username_from("bob_2").unwrap(), "bob_2");
    for bad in ["", "two words", "ąžuolas", &"x".repeat(33)] {
        let Err(CliError::Message(text)) = username_from(bad) else { panic!("{bad} accepted") };
        assert!(text.contains("does not work as a username"));
    }
}

#[test]
fn a_name_as_typed_becomes_a_username() {
    for (typed, name) in [
        ("alice", Some("alice")),
        ("Bob Smith", Some("bob_smith")),
        ("Šarūnas", Some("sarunas")),
        ("Žygimantas Ąžuolas", Some("zygimantas_azuolas")),
        ("Jürgen Groß", Some("jurgen_gros")),
        ("s\u{30c}aru\u{304}nas", Some("sarunas")), // decomposed accents
        ("Иван", None),
        ("j.doe-2", Some("j_doe_2")),
        ("___", None),
    ] {
        assert_eq!(plain_username(typed).as_deref(), name, "{typed}");
    }
    assert_eq!(plain_username(&"x".repeat(40)).unwrap().len(), 32);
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
fn a_typed_name_becomes_a_username_letter_by_letter() {
    for (typed, name) in [("Dvořák", "dvorak"), ("Šarūnas", "sarunas"), ("Yücel", "yucel"), ("Ýmir", "ymir"), ("Ŵyn", "wyn")] {
        assert_eq!(plain_username(typed).as_deref(), Some(name));
    }
}

/// What asks for your password must be a file that nobody else can change.
#[test]
#[cfg(unix)]
fn a_sudo_that_others_can_change_is_passed_over() {
    let dir = tempfile::tempdir().unwrap(); // under /tmp, where anyone can write
    std::fs::write(dir.path().join("su"), "").unwrap();
    std::os::unix::fs::symlink(dir.path().join("su"), dir.path().join("linked")).unwrap();
    let own = dir.path().to_str().unwrap();
    let path = format!("{own}:bin:/bin");
    if Path::new("/bin/su").exists() {
        assert_eq!(root_tool("su", &path), Some("/bin/su".into()));
    }
    assert_eq!(root_tool("sh", &path), None, "it does not run as root");
    assert_eq!(root_tool("linked", &path), None);
    assert_eq!(root_tool("su", own), None);
}

#[test]
fn a_program_says_its_version_without_being_run() {
    let version = |text: &str| written_version(text.as_bytes());
    assert_eq!(version("\0\x01chatty-version=0.8.10;\0"), Some([0, 8, 10]));
    assert_eq!(version("chatty-version= chatty-version=1.2.3;"), Some([1, 2, 3]));
    for other in ["", "chatty-version=", "chatty-version=1.2.3", "chatty-version=1.2;", "chatty-version=1.2.+3;", "chatty-version=1.2.3.4;"]
    {
        assert_eq!(version(other), None, "{other}");
    }
    assert!(Some([0, 7, 9]) < Some([0, 8, 0]) && None < Some([0, 0, 0]));
}

#[test]
fn only_the_program_that_a_release_lists_for_this_system_is_known() {
    let (own, other) = ("a".repeat(64), "b".repeat(64));
    let list = format!(
        "{other}  chatty-x86_64-unknown-linux-musl.tar.gz\n{own}  chatty-x86_64-unknown-linux-musl/chatty\n{other}  chatty-x86_64-pc-windows-msvc/chatty.exe\n"
    );
    assert!(lists(&list, &own, "linux", "x86_64") && lists(&list, &own.to_uppercase(), "linux", "x86_64"));
    assert!(lists(&list, &other, "windows", "x86_64"));
    for (hash, os, arch) in [(&other, "linux", "x86_64"), (&own, "linux", "aarch64"), (&own, "windows", "x86_64")] {
        assert!(!lists(&list, hash, os, arch), "{os} {arch}");
    }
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

/// The locked program is removed only once all of it has arrived, and was kept.
#[test]
#[cfg(unix)]
fn the_locked_program_is_given_back_before_it_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (target, sums) = (dir.path().join("chatty"), dir.path().join("chatty.sums"));
    let program: Vec<u8> = (0..300_000u32).flat_map(u32::to_le_bytes).collect(); // more than a pipe holds
    std::fs::write(&target, &program).unwrap();
    std::fs::write(&sums, "hashes").unwrap();
    let shell = || std::process::Command::new("/bin/sh");
    assert!(give_back(shell(), &target, |_| fail("no room for it")).unwrap_err().to_string().contains("no room for it"));
    assert!(target.exists() && sums.exists());
    let mut kept = Vec::new();
    give_back(shell(), &target, |bytes| {
        kept = bytes.to_vec();
        Ok(())
    })
    .unwrap();
    assert!(kept == program && !target.exists() && !sums.exists());
    assert!(give_back(shell(), &target, |_| panic!("there is nothing")).is_err());
}

#[test]
fn commands_for_relays_say_what_there_is_now() {
    let gone = |words: &[&str]| args::gone(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>()).is_some();
    for words in [
        &["host"][..],
        &["host", "--onion"],
        &["serve"],
        &["relay", "r.example.org"],
        &["tor", "on"],
        &["direct", "off", "--yes"],
        &["--home", "/x", "serve"],
    ] {
        assert!(gone(words), "{words:?}");
    }
    for words in [
        &[][..],
        &["chat"],
        &["direct"],
        &["direct", "on"],
        &["add", "chatty3.x"],
        &["guard", "remove"],
        &["--home", "host", "chat"],
        &["--home"],
    ] {
        assert!(!gone(words), "{words:?}");
    }
}

#[test]
fn a_profile_does_not_take_the_username_of_another() {
    use crate::welcome::Host;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KeyStore::with_anchor(dir.path(), Box::new(NullAnchor)));
    let mut pages = setup::Pages::new(store, None);
    pages.taken = vec!["alice".into()];
    assert_eq!(pages.name("Mallard"), Ok("mallard".into()));
    for typed in ["alice", "Alice", " \u{e1}lice "] {
        assert!(pages.name(typed).unwrap_err().contains("Another profile of yours is called alice"), "{typed}");
    }
}

#[test]
fn the_first_run_s_pages_replace_an_address_only_if_it_is_the_one_you_were_shown() {
    use crate::welcome::Host;
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    let pages = setup::Pages::new(store.clone(), None);
    let bob = Identity::generate();
    let code = |byte| code("bob", &bob, byte);
    assert_eq!(pages.check(&code(1)), Ok(None));
    pages.add(&code(1), None).unwrap();
    assert_eq!(pages.check(&code(1)), Ok(None), "the same address is no news");
    assert_eq!(pages.check(&code(2)), Ok(Some(inbox(1))));
    for shown in [None, Some(inbox(3))] {
        assert!(pages.add(&code(2), shown.as_ref()).unwrap_err().contains("changed in the meantime"));
        assert_eq!(store.inbox("bob").unwrap(), Some(inbox(1)));
    }
    pages.add(&code(2), Some(&inbox(1))).unwrap();
    assert_eq!(store.inbox("bob").unwrap(), Some(inbox(2)));
}

#[test]
fn an_address_is_told_by_its_ends() {
    assert_eq!(address_ends(&inbox(1)), "2gzyxa5i … len53wid");
}

#[test]
fn the_pages_keep_a_secret_only_for_a_code_that_was_typed_back() {
    use crate::vault::MemoryKeeper;
    use crate::welcome::Host;
    let dir = tempfile::tempdir().unwrap();
    let keeper = MemoryKeeper::default();
    let kept = || keeper.0.lock().unwrap().len();
    let store = KeyStore::with_anchor(dir.path(), Box::new(NullAnchor)).with_keeper(Box::new(keeper.clone()));
    let pages = Pages::new(Arc::new(store), None);
    let code = pages.recovery().unwrap();
    assert!(pages.written("abc").unwrap_err().starts_with("A recovery code has 32"));
    assert!(pages.written(&code).is_ok());
    let another = pages.recovery().unwrap();
    assert!(pages.written(&code).unwrap_err().contains("another code") && pages.written(&another).is_ok());
    assert_eq!(kept(), 1, "the first one is forgotten");
    pages.without_recovery();
    assert_eq!(kept(), 0);
    assert!(Pages::new(store_at(dir.path()), None).recovery().is_none(), "no keyring");
}

// --- the locked window ------------------------------------------------------------

#[test]
fn clear_and_lock_are_for_the_full_window() {
    /// A screen that can do both.
    #[derive(Default)]
    struct Window(Mutex<Vec<Option<crate::screen::Clear>>>);
    impl Screen for Window {
        fn show(&self, line: Line) {
            panic!("nothing to say, but: {line}");
        }
        fn read_line(&self, _prompt: String) -> BoxFuture<'_, Option<String>> {
            Box::pin(async { None })
        }
        fn lock(&self) -> bool {
            self.0.lock().unwrap().push(None);
            true
        }
        fn clear(&self, what: crate::screen::Clear) -> bool {
            self.0.lock().unwrap().push(Some(what));
            true
        }
    }
    use crate::screen::Clear;
    let mut sh = Shell::new();
    sh.feed(&["/to friends", "/clear"]);
    assert!(sh.screen.last().contains("only Chatty's full window can be cleared"));
    sh.feed(&["/lock"]);
    assert!(sh.screen.last().contains("only Chatty's full window can be locked"));
    sh.feed(&["/clear bob"]);
    assert!(sh.screen.last().contains("usage"));
    assert!(sh.sent().is_empty());

    let window = Arc::new(Window::default());
    let state = Arc::new(ChatState { store: sh.store.clone(), current: Mutex::new(None), linked: None });
    let mut shell = ChatShell::new(sh.client.clone(), state.clone(), window.clone(), MAX_FILE_SIZE);
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(async {
        shell.handle_line("/clear").await;
        *state.current.lock().unwrap() = Some(Conversation::group_chat("friends", names(&["bob", "carol"])).unwrap());
        for line in ["/clear", "/clear all", "/lock"] {
            assert!(shell.handle_line(line).await);
        }
    });
    let done = [Some(Clear::Chat(None)), Some(Clear::Chat(Some("#friends".into()))), Some(Clear::All), None];
    assert_eq!(*window.0.lock().unwrap(), done);
}

#[test]
fn only_the_passphrase_of_who_chats_opens_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    let me = store.public_key().unwrap();
    let typed = |text: &[u8]| Typed { text: zeroize::Zeroizing::new(String::from_utf8(text.to_vec()).unwrap()), ..Typed::default() };
    let same = dir.path().to_owned();
    let opened = Arc::new(Mutex::new(0));
    let opens = {
        let count = opened.clone();
        opens_for(
            move || store_at(&same),
            me,
            move |store, identity| {
                assert_eq!((identity.public(), store.has_private_key()), (&me, true));
                *count.lock().unwrap() += 1;
                Ok(())
            },
        )
    };
    assert_eq!(opens(typed(PW)), Ok(()));
    assert!(opens(typed(b"not the passphrase")).is_err());
    assert_eq!(*opened.lock().unwrap(), 1);
    // Someone put their own keys there, to open the window with their own passphrase.
    let other = dir.path().join("other");
    store_at(&other).create("alice", b"mallory's own").unwrap();
    let opens = opens_for(move || store_at(&other), me, |_, _| panic!("opened"));
    assert!(opens(typed(b"mallory's own")).unwrap_err().contains("not the ones"));
}

#[test]
fn a_passphrase_saved_by_an_older_chatty_opens_as_it_is_typed() {
    // On Windows, versions up to 0.3 missed both of these characters, later ones the emoji.
    for saved in ["a@b😀 lamp", "a@b lamp", "ab lamp"] {
        let dir = tempfile::tempdir().unwrap();
        let store = store_at(dir.path());
        store.create("alice", saved.as_bytes()).unwrap();
        let typed = Typed { text: "a@b😀 lamp".to_owned().into(), alt_gr: "@😀".to_owned().into() };
        assert!(typed.open(&store, |passphrase| store.unlock(passphrase)).is_ok(), "{saved}");
        assert!(store.unlock("a@b😀 lamp".as_bytes()).is_ok(), "saved in full from now on");
        let wrong = Typed { text: "a@c😀 lamp".to_owned().into(), alt_gr: "@😀".to_owned().into() };
        assert!(wrong.open(&store, |passphrase| store.unlock(passphrase)).is_err());
    }
}

/// A Mesh that appears offline: whoever you write to is dialed first, which here never ends.
#[derive(Default)]
struct Hidden {
    dialed: Mutex<Vec<String>>,
    /// What was dialed when you went offline.
    before: Mutex<Option<usize>>,
}

impl Messenger for Hidden {
    fn send<'a>(&'a self, _: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(async move {
            self.dialed.lock().unwrap().push(text.to_owned());
            std::future::pending().await
        })
    }

    fn send_file(
        &self,
        _: Conversation,
        _: OutgoingFile,
        _: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        Box::pin(std::future::pending())
    }

    fn to_dial(&self, conversation: &Conversation) -> Vec<String> {
        conversation.recipients()
    }
}

impl Appear for Hidden {
    fn appear(&self, _: bool) -> BoxFuture<'_, String> {
        *self.before.lock().unwrap() = Some(self.dialed.lock().unwrap().len());
        Box::pin(async { "done".into() })
    }
}

#[test]
fn going_offline_calls_off_all_that_waits_to_be_sent() {
    let sh = Shell::new();
    let mesh = Arc::new(Hidden::default());
    let state = Arc::new(ChatState { store: sh.store.clone(), current: Mutex::new(None), linked: None });
    let mut shell = ChatShell::new(mesh.clone(), state, sh.screen.clone(), MAX_FILE_SIZE).with_presence(mesh.clone());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let said = |text: &str| sh.screen.lines.lock().unwrap().iter().filter(|line| line.text().contains(text)).count();
    runtime.block_on(async {
        for line in ["/to bob", "one", "two", "three"] {
            shell.handle_line(line).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(*mesh.dialed.lock().unwrap(), ["one"], "the others wait for it");
        shell.handle_line("/offline").await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(said("not sent to bob: you went offline"), 3);
        assert_eq!((mesh.dialed.lock().unwrap().len(), *mesh.before.lock().unwrap()), (1, Some(1)), "nobody is dialed for them");
        // What you write after that is meant.
        shell.handle_line("four").await;
        tokio::task::yield_now().await;
        assert_eq!(*mesh.dialed.lock().unwrap(), ["one", "four"]);
        shell.close().await;
    });
    assert_eq!(said("not sent to bob: the chat ended"), 1);
}

// --- without your identity key ------------------------------------------------------

/// A chat as it runs: the identity key is gone.
fn running() -> Shell {
    let mut sh = Shell::new();
    sh.store.set_direct(Some(own_inbox())).unwrap();
    let home = sh.store.home.clone();
    sh.shell = std::mem::replace(&mut sh.shell, Shell::new().shell).for_app(true).with_stores(move || store_at(&home));
    let identity = store_at(&sh.store.home).unlock(PW).unwrap();
    helper_for(&sh.store, identity).unwrap();
    assert!(!sh.store.has_private_key());
    sh
}

impl Shell {
    /// Type `line` with these passphrases, and what was asked and said last.
    fn with_passphrases(&mut self, line: &str, passphrases: Option<Vec<&'static [u8]>>) -> (Vec<String>, String) {
        *self.screen.passphrases.lock().unwrap() = passphrases;
        self.feed(&[line]);
        (std::mem::take(&mut *self.screen.asked.lock().unwrap()), self.screen.last())
    }
}

#[test]
fn a_change_is_signed_by_your_passphrase_and_nothing_else_changes() {
    let mut sh = running();
    let before = sh.store.snapshot().unwrap();
    let same = |sh: &Shell| {
        let now = sh.store.snapshot().unwrap();
        assert_eq!((&now.contacts, &now.groups, &now.inboxes), (&before.contacts, &before.groups, &before.inboxes));
    };
    // Not typed, or not right: all stays as it was. A screen without the page names the command.
    let (asked, said) = sh.with_passphrases("/newgroup pair bob carol", Some(vec![b"wrong"]));
    assert!(asked.len() == 1 && asked[0].contains("pair: bob, carol") && said.contains("no group made"), "{asked:?} {said}");
    same(&sh);
    let (_, said) = sh.with_passphrases("/newgroup pair bob carol", None);
    assert!(said.contains("use 'chatty group create pair bob carol' in a terminal"), "{said}");
    sh.screen.reply("yes");
    let (_, said) = sh.with_passphrases("/remove bob", Some(vec![]));
    assert!(said.contains("kept bob"), "{said}");
    same(&sh);
    // What can't be done is said before you are asked.
    let (asked, said) = sh.with_passphrases("/newgroup pair nobody", Some(vec![PW]));
    assert!(asked.is_empty() && said.contains("no group made"), "{asked:?} {said}");

    let (_, said) = sh.with_passphrases("/newgroup pair bob", Some(vec![b"wrong", PW]));
    assert!(said.contains("made group pair"), "{said}");
    sh.with_passphrases("/groupadd pair carol", Some(vec![PW]));
    assert_eq!(sh.store.group("pair").unwrap().unwrap(), names(&["bob", "carol"]));

    let dave = Identity::generate();
    let line = format!("/add {}", code("dave", &dave, 1).encode());
    sh.screen.reply("yes");
    let (asked, _) = sh.with_passphrases(&line, Some(vec![]));
    assert!(asked[0].contains(&dave.public().fingerprint()), "{asked:?}");
    assert_eq!(sh.store.contact("dave").unwrap(), None);
    sh.screen.reply("yes");
    let (asked, said) = sh.with_passphrases(&line, Some(vec![PW]));
    assert!(asked.len() == 1 && said.contains("saved dave's address"), "once, for both: {said}");
    assert_eq!(sh.store.snapshot().unwrap().clients["dave"], code("dave", &dave, 1).client);
    sh.screen.reply("yes");
    sh.with_passphrases("/remove dave", Some(vec![PW]));
    assert_eq!(sh.store.contact("dave").unwrap(), None);
    assert!(!sh.store.has_private_key());
}

/// While the question stands, another terminal puts another key under that name: that one was not confirmed.
#[test]
fn a_change_is_the_one_that_you_confirmed() {
    let mut sh = running();
    let home = sh.store.home.clone();
    sh.shell = std::mem::replace(&mut sh.shell, Shell::new().shell).with_stores(move || {
        let elsewhere = store_at(&home);
        elsewhere.unlock(PW).unwrap();
        if elsewhere.contact("bob").unwrap().is_some() {
            elsewhere.remove_contact("bob").unwrap();
        }
        elsewhere.add_contact("bob", *Identity::generate().public()).unwrap();
        store_at(&home)
    });
    sh.screen.reply("yes");
    let (_, said) = sh.with_passphrases("/remove bob", Some(vec![PW]));
    assert!(said.contains("not the contact any more that you were asked about"), "{said}");
    assert!(sh.store.contact("bob").unwrap().is_some());
}

#[test]
fn a_chat_starts_only_once_the_identity_key_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let store = alice(dir.path());
    store.set_direct(Some(own_inbox())).unwrap();
    let code = store.invite().unwrap().encode();
    let identity = store.unlock(PW).unwrap();
    let kept = identity.clone();
    assert!(helper_for(&store, identity).unwrap_err().to_string().contains("could not wipe"));
    let signer = helper_for(&store, kept).unwrap(); // the last of it
    assert!(signer.counts(SystemTime::now()) && *signer.public() == store.public_key().unwrap());
    // Your code can still be shown, unless your address is another one by now.
    assert!(!store.has_private_key() && store.invite().unwrap().encode() == code);
    let elsewhere = store_at(dir.path());
    elsewhere.unlock(PW).unwrap();
    elsewhere.set_direct(Some(inbox(3))).unwrap();
    assert!(store.invite().unwrap_err().is_locked());
}

#[derive(Clone, Default)]
struct Told(Arc<Mutex<Vec<Option<Left>>>>);

impl RunsOut for Told {
    fn tell(&self, left: Left) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().push(Some(left));
        Box::pin(async {})
    }

    fn go_on(&self) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().push(None);
        Box::pin(async {})
    }
}

#[test]
fn you_are_asked_once_a_day_and_go_on_once_you_typed_it() {
    let me = Identity::generate();
    let hour = 1_800_000_000 / 3600;
    let at = move |minutes: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(hour * 3600 + minutes * 60);
    let signer = Arc::new(Signer::new(Helper::new(&me, at(5))));
    let (clock, told, look) = (Arc::new(Mutex::new(at(5))), Told::default(), Arc::new(tokio::sync::Notify::new()));
    let now = clock.clone();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let watching = tokio::spawn(once_a_day(signer.clone(), look.clone(), move || *now.lock().unwrap(), told.clone()));
        let step = async |minutes: u64| {
            *clock.lock().unwrap() = at(minutes);
            for _ in 0..3 {
                look.notify_one();
                tokio::task::yield_now().await;
            }
            std::mem::take(&mut *told.0.lock().unwrap())
        };
        let day = 25 * 60;
        assert_eq!(step(23 * 60).await, []);
        assert_eq!(step(day - 60).await, [Some(Left::AnHour)]);
        assert_eq!(step(day - 30).await, []);
        assert_eq!(step(day - 10).await, [Some(Left::Minutes)]);
        signer.renew(Helper::new(&me, at(day - 9))).unwrap();
        assert_eq!(step(day - 9).await, [], "typed in time: nothing was lost");
        assert_eq!(step(day + 10).await, []);
        // The computer slept for two days.
        assert_eq!(step(4 * day).await, [Some(Left::Nothing)]);
        assert_eq!(step(4 * day + 1).await, []);
        signer.renew(Helper::new(&me, at(4 * day + 2))).unwrap();
        assert_eq!(step(4 * day + 2).await, [None]);
        // Its clock is set back to before the unlock.
        assert_eq!(step(day).await, [Some(Left::Nothing)]);
        watching.abort();
    });
}
