// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! End-to-end tests: a real relay server and several clients over localhost.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chatty::chats::{open_body, pad, seal_body, ChatBody, PADDED_SIZES};
use chatty::client::{Client, LoginFailure, Options, Security, Target};
use chatty::crypto::{
    Certificate, Confirm, Context, Handshake, Identity, Init, Proof, PublicIdentity, Reply, Responder, Session, Signer, Stage, Step,
    CERTIFICATE_SIZE, TAG_SIZE,
};
use chatty::logging::Level;
use chatty::protocol::{FrameReader, FrameWriter, Message, PROTOCOL_VERSION};
use chatty::server::Limits;
use common::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::sleep;

type Conn = (FrameReader<tokio::net::tcp::OwnedReadHalf>, FrameWriter<tokio::net::tcp::OwnedWriteHalf>);

/// Log in without the client, to act like a modified (malicious) client.
async fn raw_login(net: &Network, username: &str, identity: &Signer) -> Conn {
    let (read, write) = TcpStream::connect((HOST, net.server.port())).await.unwrap().into_split();
    let (mut reader, mut writer) = (FrameReader::new(read, Some(TIMEOUT)), FrameWriter::new(write));
    assert_eq!(Visit::default().run(&mut reader, &mut writer, username, identity).await.unwrap(), Message::Welcome);
    (reader, writer)
}

type Reader = FrameReader<tokio::net::tcp::OwnedReadHalf>;
type Writer = FrameWriter<tokio::net::tcp::OwnedWriteHalf>;

/// What `own` signs its handshakes with `peer` for, on the test relay.
fn context(own: &str, peer: &str) -> Context {
    Context { version: PROTOCOL_VERSION, relay: HOST.into(), own_name: own.into(), peer_name: peer.into() }
}

fn init_message(peer: &str, init: &Init) -> Message {
    Message::Offer { peer: peer.into(), step: Step::Init(init.clone()) }
}

fn reply_message(peer: &str, reply: &Reply) -> Message {
    Message::Offer { peer: peer.into(), step: Step::Reply(reply.clone()) }
}

fn confirm_message(peer: &str, confirm: &Confirm) -> Message {
    Message::Offer { peer: peer.into(), step: Step::Confirm(confirm.clone()) }
}

fn is_offer(message: &Message, stage: Stage) -> bool {
    matches!(message, Message::Offer { step, .. } if step.stage() == stage)
}

/// The next handshake message that `pick` wants, skipping anything else.
async fn next_step<T>(reader: &mut Reader, pick: impl Fn(Step) -> Option<T>) -> T {
    loop {
        let message = tokio::time::timeout(TIMEOUT, reader.receive()).await.expect("no handshake message in time").unwrap();
        if let Message::Offer { step, .. } = message {
            if let Some(found) = pick(step) {
                return found;
            }
        }
    }
}

async fn next_init(reader: &mut Reader) -> Init {
    next_step(reader, |step| if let Step::Init(init) = step { Some(init) } else { None }).await
}

async fn next_reply(reader: &mut Reader) -> Reply {
    next_step(reader, |step| if let Step::Reply(reply) = step { Some(reply) } else { None }).await
}

async fn next_confirm(reader: &mut Reader) -> Confirm {
    next_step(reader, |step| if let Step::Confirm(confirm) = step { Some(confirm) } else { None }).await
}

/// Who a handshake is between, and how its messages are addressed: to the
/// peer through a real relay, or, from a fake relay, as coming from `name`.
struct Between<'a> {
    name: &'a str,
    peer: &'a str,
    key: PublicIdentity,
    fake_relay: bool,
}

impl Between<'_> {
    fn address(&self) -> &str {
        if self.fake_relay {
            self.name
        } else {
            self.peer
        }
    }
}

/// As `name`, start a handshake with `peer` and finish it, as an honest client would.
async fn raw_handshake(reader: &mut Reader, writer: &mut Writer, identity: &Signer, who: &Between<'_>) -> Session {
    let (mut handshake, init) = Handshake::initiate(identity, who.key, context(who.name, who.peer)).unwrap();
    writer.send(&init_message(who.address(), &init)).await.unwrap();
    let reply = next_reply(reader).await;
    let (session, confirm) = handshake.complete(identity, &reply).unwrap();
    writer.send(&confirm_message(who.address(), &confirm)).await.unwrap();
    session
}

/// As `name`, answer `peer`'s next Init and its Confirm, as an honest client would.
async fn raw_answer(reader: &mut Reader, writer: &mut Writer, identity: &Signer, who: &Between<'_>) -> Session {
    let init = next_init(reader).await;
    let (mut responder, reply) = Responder::respond(identity, who.key, context(who.name, who.peer), &init).unwrap();
    writer.send(&reply_message(who.address(), &reply)).await.unwrap();
    let confirm = next_confirm(reader).await;
    responder.confirm(&confirm).unwrap()
}

/// Log in as `name` and complete a handshake with `peer`, to send hand-made messages.
async fn raw_session(net: &Network, name: &str, peer: &str) -> (Conn, Session) {
    let identity = net.identities[name].clone();
    let (mut reader, mut writer) = raw_login(net, name, &identity).await;
    let who = Between { name, peer, key: *net.identities[peer].public(), fake_relay: false };
    let session = raw_handshake(&mut reader, &mut writer, &identity, &who).await;
    ((reader, writer), session)
}

fn ad(sender: &str, recipient: &str) -> Vec<u8> {
    [b"chatty/message/v1".as_slice(), b"\0", sender.as_bytes(), b"\0", recipient.as_bytes()].concat()
}

async fn send_raw(conn: &mut Conn, session: &mut Session, sender: &str, recipient: &str, plaintext: &[u8]) {
    let (counter, ciphertext) = session.encrypt(plaintext, &ad(sender, recipient)).unwrap();
    conn.1.send(&Message::Cipher { peer: recipient.into(), counter, ciphertext }).await.unwrap();
}

fn text_body(text: &str) -> Vec<u8> {
    ChatBody::text(text, None).unwrap().encode().unwrap()
}

fn live_contacts(entries: &[(&str, PublicIdentity)]) -> Arc<Mutex<HashMap<String, PublicIdentity>>> {
    Arc::new(Mutex::new(entries.iter().map(|(n, k)| (n.to_string(), *k)).collect()))
}

fn is_cipher_from(message: &Message) -> bool {
    matches!(message, Message::Cipher { .. })
}

#[test]
fn direct_messages_both_ways() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let (bob, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "hi bob").await.unwrap();
        assert_eq!(bob_inbox.next_message().await, ("alice".into(), "hi bob".into(), None));
        bob.send(&direct("alice"), "hi alice").await.unwrap();
        assert_eq!(alice_inbox.next_message().await, ("bob".into(), "hi alice".into(), None));
        net.close().await;
    });
}

#[test]
fn messages_sent_before_the_handshake_arrive_in_order() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        for i in 0..5 {
            alice.send(&direct("bob"), &format!("msg {i}")).await.unwrap();
        }
        for i in 0..5 {
            assert_eq!(bob_inbox.next_text().await, format!("msg {i}"));
        }
        net.close().await;
    });
}

#[test]
fn a_group_message_reaches_every_member_and_the_relay_sees_no_plaintext() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        let (_, carol_inbox) = net.join("carol", Options::default()).await;
        alice.send(&group("secretclub", &["bob", "carol"]), "the password is swordfish").await.unwrap();
        let expected = ("alice".to_string(), "the password is swordfish".to_string(), Some("secretclub".to_string()));
        assert_eq!(bob_inbox.next_message().await, expected);
        assert_eq!(carol_inbox.next_message().await, expected);
        let routed = net.spy.routed.lock().unwrap().clone();
        assert!(!routed.is_empty());
        for (_, message) in routed {
            let wire = message.encode().unwrap();
            let wire = String::from_utf8_lossy(&wire);
            assert!(!wire.contains("swordfish") && !wire.contains("secretclub"));
        }
        net.close().await;
    });
}

#[test]
fn the_relay_log_names_nobody() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, _) = net.join("alice", fast()).await;
        let (_bob, bob_events) = net.join("bob", fast()).await;
        let (_carol, carol_events) = net.join("carol", fast()).await;
        alice.send(&direct("bob"), "hi bob").await.unwrap();
        assert_eq!(bob_events.next_text().await, "hi bob");
        alice.send(&group("friends", &["bob", "carol"]), "hi all").await.unwrap();
        assert_eq!(bob_events.next_text().await, "hi all");
        assert_eq!(carol_events.next_text().await, "hi all");
        sleep(10 * fast().ack_delay).await; // the acks go back too
        let relay_log = net.relay_log.clone();
        net.close().await; // offline is logged too

        let log = relay_log.lock().unwrap().clone();
        assert!(log.iter().any(|(_, line)| line.contains("online")), "the test should see the relay log: {log:?}");
        let names = ["alice", "bob", "carol"];
        for (level, line) in &log {
            assert!(!names.iter().any(|name| line.contains(name)), "a log line names a user: {line}");
            // Without --verbose, not even that someone came or went is recorded.
            assert!(
                *level == Level::Debug || !(line.contains("online") || line.contains("offline")),
                "a default log line records presence: {line}"
            );
        }
    });
}

#[test]
fn an_inbox_carries_messages_only_to_and_from_its_owner() {
    run(async {
        let mut net = Network::inbox(&["alice", "bob", "carol"], "bob").await;
        let (alice, alice_events) = net.join("alice", fast()).await;
        let (bob, bob_events) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "to the owner").await.unwrap();
        assert_eq!(bob_events.next_text().await, "to the owner");
        bob.send(&direct("alice"), "from the owner").await.unwrap();
        assert_eq!(alice_events.next_text().await, "from the owner");

        // Another visitor writes to Alice, who is online, and to a name nobody has:
        // the same answer for both, so Carol learns nothing about Bob's other contacts.
        let carol = net.identities["carol"].clone();
        let (mut reader, mut writer) = raw_login(&net, "carol", &carol).await;
        for peer in ["alice", "nobody"] {
            writer.send(&Message::Cipher { peer: peer.into(), counter: 0, ciphertext: vec![7; 300] }).await.unwrap();
            assert_eq!(reader.receive().await.unwrap(), Message::Undeliverable { peer: peer.into() });
        }
        // and nothing of it reached Alice
        sleep(10 * fast().ack_delay).await;
        assert!(alice_events.no_messages());
        assert!(alice_events.notices().iter().all(|notice| !notice.contains("carol")), "{:?}", alice_events.notices());
        net.close().await;
    });
}

#[test]
fn strangers_are_ignored() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        let bob_key = *net.identities["bob"].public();
        let (mallory, _) = net.join_with("mallory", Options::default(), live_contacts(&[("bob", bob_key)]), None).await.unwrap();
        mallory.send(&direct("bob"), "click this link").await.unwrap();
        bob_inbox.wait_for_notice(&["mallory"]).await;
        assert!(bob_inbox.no_messages());
        net.close().await;
    });
}

#[test]
fn the_client_refuses_a_challenge_for_another_relay() {
    // A malicious relay forwards another relay's challenge to log in there as
    // you. The challenge names the other relay, so the client must not sign it.
    run(async {
        let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let seen = received.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let (read, write) = tcp.into_split();
            let (mut reader, mut writer) = (FrameReader::new(read, Some(TIMEOUT)), FrameWriter::new(write));
            let hello = reader.receive().await.unwrap();
            seen.lock().unwrap().push(hello.clone());
            let Message::Hello { nonce, .. } = hello else { panic!("no hello") };
            writer.send(&challenge(&nonce, &host(), "victim.example.org")).await.unwrap();
            loop {
                let Ok(message) = reader.receive().await else { break };
                seen.lock().unwrap().push(message);
            }
        });
        let target = plain_target(port);
        let contacts = live_contacts(&[]);
        let error = Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            contacts,
            Arc::new(Recorder::default()),
            None,
            Options::default(),
            &target,
        )
        .await
        .err()
        .unwrap();
        assert!(error.message.contains("victim.example.org"), "{error}");
        sleep(Duration::from_millis(50)).await;
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert!(matches!(received[0], Message::Hello { .. })); // no Auth was ever sent
    });
}

/// Dial a relay that answers the hello with `answer`: how it went for "alice", and every byte it got from her.
async fn dial_a_relay_that_answers(
    answer: impl FnOnce([u8; 32]) -> Message + Send + 'static,
    alice: Arc<Signer>,
) -> (LoginFailure, Vec<u8>) {
    dial_an_inbox_of(*host().public(), answer, alice).await
}

async fn dial_an_inbox_of(
    owner: PublicIdentity,
    answer: impl FnOnce([u8; 32]) -> Message + Send + 'static,
    alice: Arc<Signer>,
) -> (LoginFailure, Vec<u8>) {
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
    let target = Target { owner, ..plain_target(listener.local_addr().unwrap().port()) };
    let relay = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let (mut read, write) = tcp.into_split();
        let mut writer = FrameWriter::new(write);
        let mut size = [0; 4];
        read.read_exact(&mut size).await.unwrap();
        let mut hello = vec![0; u32::from_be_bytes(size) as usize];
        read.read_exact(&mut hello).await.unwrap();
        let Ok(Message::Hello { nonce, .. }) = Message::decode(&hello) else { panic!("no hello") };
        writer.send(&answer(nonce)).await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(TIMEOUT, read.read_to_end(&mut rest)).await.expect("she hangs up");
        [hello, rest].concat()
    });
    let recorder = Arc::new(Recorder::default());
    let error = Client::connect("alice", alice, live_contacts(&[]), recorder, None, Options::default(), &target).await.err().unwrap();
    (error.kind, relay.await.unwrap())
}

/// Whoever took over an inbox's address, but lacks its owner's key, learns neither who came nor their key.
#[test]
fn an_impostor_inbox_never_sees_the_visitor_s_name_or_key() {
    use base64::Engine;
    run(async {
        let alice = Arc::new(Signer::generate());
        let old = [5; 32]; // the nonce of an earlier login, of the impostor's own
        type Answer = Box<dyn FnOnce([u8; 32]) -> Message + Send>;
        let changed = |edit: fn(&mut Proof, &mut [u8; 32])| -> Answer {
            Box::new(move |nonce| {
                let Message::Challenge { mut nonce, server, mut proof } = challenge(&nonce, &host(), HOST) else { panic!() };
                edit(&mut proof, &mut nonce);
                Message::Challenge { nonce, server, proof }
            })
        };
        let answers: Vec<(&str, Answer)> = vec![
            ("signed with a key of its own", Box::new(|nonce| challenge(&nonce, &Signer::generate(), HOST))),
            ("a genuine signature of another login", Box::new(move |_| challenge(&old, &host(), HOST))),
            (
                "a genuine signature of another connection",
                Box::new(|nonce| {
                    let visit = Visit { nonce, binding: [1; 32], ..Visit::default() };
                    let proof = host().sign(|by| visit.login().owner_payload(&[9; 32], by)).unwrap();
                    Message::Challenge { nonce: [9; 32], server: HOST.into(), proof }
                }),
            ),
            ("a changed signature", changed(|proof, _| proof.signature[63] ^= 1)),
            ("a changed nonce", changed(|_, nonce| nonce[0] ^= 1)),
            ("no signature", changed(|proof, _| proof.signature = [0; 64])),
            (
                "the certificate of someone else",
                changed(|proof, _| proof.certificate = Signer::generate().sign(|_| vec![]).unwrap().certificate),
            ),
            ("words that only the owner's own inbox can say", Box::new(|_| Message::Error { reason: "not a member of this relay".into() })),
            ("a clock said to be wrong", Box::new(|_| Message::Error { reason: chatty::protocol::OTHER_TIME.into() })),
        ];
        for (what, answer) in answers {
            let (failure, seen) = dial_a_relay_that_answers(answer, alice.clone()).await;
            assert_eq!(failure, LoginFailure::NotTheirs, "{what}");
            let key = alice.public().raw();
            let forms = [b"alice".to_vec(), key.to_vec(), base64::engine::general_purpose::STANDARD.encode(key).into_bytes()];
            for form in forms {
                assert!(!seen.windows(form.len()).any(|w| w == form), "{what}: {}", String::from_utf8_lossy(&seen));
            }
        }
        // To the genuine one she does say who she is, so the test sees what it looks for.
        let (failure, seen) = dial_a_relay_that_answers(|nonce| challenge(&nonce, &host(), HOST), alice.clone()).await;
        assert!(failure != LoginFailure::NotTheirs && seen.windows(5).any(|w| w == b"alice"));
    });
}

/// A stolen helper key of the owner opens nothing once its day is over, and a wrong clock is called one.
#[test]
fn an_inbox_with_a_helper_key_of_another_day_is_told_nothing() {
    run(async {
        let (owner, alice) = (Arc::new(Identity::generate()), Arc::new(Signer::generate()));
        for (hours, fits) in [(1, true), (26, false), (24 * 30, false)] {
            let now = SystemTime::now() - Duration::from_secs(hours * 3600);
            let public = *owner.public();
            let owner = owner.clone();
            let answer = move |nonce| {
                let visit = Visit { owner: public, server: HOST.into(), nonce, ..Visit::default() };
                let proof = proof_at(&owner, now, |by| visit.login().owner_payload(&[9; 32], by));
                Message::Challenge { nonce: [9; 32], server: HOST.into(), proof }
            };
            let (failure, seen) = dial_an_inbox_of(public, answer, alice.clone()).await;
            assert_eq!(failure == LoginFailure::Clock, !fits, "{failure:?}");
            assert_eq!(seen.windows(5).any(|w| w == b"alice"), fits);
        }
    });
}

/// An inbox that asks for the older login, or says it speaks only that, gets nothing more either.
#[test]
fn an_inbox_cannot_talk_a_visitor_into_an_older_login() {
    run(async {
        let alice = Arc::new(Signer::generate());
        for answer in [Message::OtherHello { version: 3 }, Message::Error { reason: "your Chatty is too new".into() }, Message::Welcome] {
            let (_, seen) = dial_a_relay_that_answers(move |_| answer, alice.clone()).await;
            let hello = Message::decode(&seen).expect("one hello, and nothing after it");
            assert!(matches!(hello, Message::Hello { .. }));
        }
        // The challenge of Chatty 0.6, which nobody signed, is not even a message here.
        let old = format!(r#"{{"type":"challenge","nonce":"{}=","server":"{HOST}"}}"#, "A".repeat(43));
        assert!(Message::decode(old.as_bytes()).is_err());
    });
}

#[test]
fn an_impostor_cannot_complete_the_handshake() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        // Mallory grabbed the username "bob" on the relay before the real Bob,
        // and runs a modified client that answers handshakes with her own key.
        let mallory = Signer::generate();
        let (mut reader, mut writer) = raw_login(&net, "bob", &mallory).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        alice.send(&direct("bob"), "my secret").await.unwrap();
        let init = next_init(&mut reader).await;
        let alice_key = *net.identities["alice"].public();
        let mut reply = Reply {
            ephemeral: [7; 32],
            kem_ciphertext: Box::new([7; chatty::crypto::KEM_CIPHERTEXT_SIZE]),
            answers: init.hash(),
            proof: Proof { certificate: Certificate::from_bytes([0; CERTIFICATE_SIZE]), signature: [0; 64] },
        };
        let step = Step::Reply(reply.clone());
        reply.proof = mallory.sign(|by| step.payload(&context("bob", "alice"), mallory.public(), &alice_key, by)).unwrap();
        writer.send(&reply_message("alice", &reply)).await.unwrap();
        alice_inbox.wait_for_notice(&["WARNING", "bob", "impersonating"]).await;
        reader.read_timeout = Some(Duration::from_millis(200));
        assert!(reader.receive().await.is_err()); // Alice sent nothing more: no Confirm
        assert!(net.spy.ciphers("alice").is_empty());
        net.close().await;
    });
}

#[test]
fn an_honest_client_refuses_offers_meant_for_another_key() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        // A relay that sends Alice's offer to the wrong "bob" gets no answer at all.
        let alice_key = *net.identities["alice"].public();
        let wrong_bob = Arc::new(Signer::generate());
        let recorder = Arc::new(Recorder::default());
        let _wrong = Client::connect(
            "bob",
            wrong_bob,
            live_contacts(&[("alice", alice_key)]),
            recorder.clone(),
            None,
            Options::default(),
            &net.target(),
        )
        .await
        .unwrap();
        let (alice, _) = net.join("alice", Options::default()).await;
        alice.send(&direct("bob"), "my secret").await.unwrap();
        recorder.wait_for_notice(&["WARNING", "alice"]).await;
        assert!(recorder.no_messages());
        net.close().await;
    });
}

#[test]
fn an_offline_contact_is_reported() {
    run(async {
        let mut net = Network::new(&["alice", "dave"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        alice.send(&direct("dave"), "are you there?").await.unwrap();
        alice_inbox.wait_for_notice(&["dave", "not online"]).await;
        net.close().await;
    });
}

#[test]
fn the_session_recovers_after_the_peer_restarts() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (bob, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "first").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "first");
        bob.close().await; // Bob restarts: his session keys are gone
        sleep(Duration::from_millis(50)).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "lost while re-keying").await.unwrap();
        bob_inbox.wait_for_notice(&["alice"]).await;
        sleep(Duration::from_millis(100)).await;
        alice.send(&direct("bob"), "after recovery").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "after recovery");
        net.close().await;
    });
}

#[test]
fn replayed_messages_are_shown_only_once() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "warm up").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "warm up");
        // The relay delivers the next message twice.
        alice.send(&direct("bob"), "transfer 5 euro").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "transfer 5 euro");
        let copy = net.spy.ciphers("alice").last().unwrap().clone();
        net.server.inject("alice", &copy);
        bob_inbox.wait_for_notice(&["could not decrypt"]).await;
        sleep(Duration::from_millis(100)).await;
        assert!(bob_inbox.no_messages());
        net.close().await;
    });
}

#[test]
fn a_replayed_init_is_answered_but_changes_nothing() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "hello").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hello");
        let first = offers_from(&net, "alice", Stage::Init).into_iter().next().expect("alice's Init");
        // The relay sends Alice's old Init to Bob again. Bob answers (he cannot
        // tell it is old), but only Alice's Confirm would make him switch.
        net.server.inject("alice", &first);
        assert!(until(|| offers_from(&net, "bob", Stage::Reply).len() == 2).await, "Bob answers");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(offers_from(&net, "alice", Stage::Confirm).len(), 1, "Alice confirmed an answer to an old Init");
        alice.send(&direct("bob"), "still the same session").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "still the same session");
        bob.send(&direct("alice"), "both ways").await.unwrap();
        assert_eq!(alice_inbox.next_text().await, "both ways");
        sleep(2 * fast().confirm_timeout).await;
        assert!(
            alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty(),
            "{:?} {:?}",
            alice_inbox.notices(),
            bob_inbox.notices()
        );
        net.close().await;
    });
}

#[test]
fn withheld_messages_are_detected() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        net.spy.set(|_, m| match &m {
            Message::Cipher { counter: 1, .. } => None, // the relay deletes the second message
            _ => Some(m),
        });
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        for text in ["meet at 8", "don't go, it's a trap", "see you"] {
            alice.send(&direct("bob"), text).await.unwrap();
        }
        assert_eq!(bob_inbox.next_text().await, "meet at 8");
        assert_eq!(bob_inbox.next_text().await, "see you");
        assert!(bob_inbox.has_notice(&["1 message", "missing", "they were lost or held back on the way, or alice never sent them"]));
        net.close().await;
    });
}

#[test]
fn a_forced_rekey_still_warns_about_lost_messages() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        net.spy.set(|sender, m| match m {
            Message::Cipher { peer, counter: 1, ciphertext } if sender == "alice" => {
                Some(Message::Cipher { peer, counter: 1, ciphertext: vec![0; ciphertext.len()] })
            }
            m => Some(m),
        });
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "meet at 8").await.unwrap();
        alice.send(&direct("bob"), "don't go, it's a trap").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "meet at 8");
        bob_inbox.wait_for_notice(&["WARNING", "may have been lost"]).await;
        sleep(Duration::from_millis(100)).await; // the re-key completes
        alice.send(&direct("bob"), "see you").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "see you");
        net.close().await;
    });
}

#[test]
fn closing_on_purpose_is_not_reported_but_the_relay_going_away_is() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.close().await;
        sleep(Duration::from_millis(50)).await;
        assert!(alice.is_closed());
        assert!(!alice_inbox.has_notice(&["disconnected"]));
        net.server.stop().await;
        bob_inbox.wait_for_notice(&["disconnected"]).await;
        net.close().await;
    });
}

#[test]
fn unknown_contacts_and_invalid_text_are_refused() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        assert!(alice.send(&direct("zed"), "hi").await.is_err());
        assert!(alice.send(&group("g", &["zed"]), "hi").await.is_err());
        assert!(alice.send(&direct("bob"), "\x1b[2Jgotcha").await.is_err());
        net.close().await;
    });
}

#[test]
fn a_login_refused_by_the_allowlist_says_who_can_let_you_in() {
    run(async {
        let members = live_contacts(&[]);
        let mut net = Network::with_limits(&["alice"], Limits::default(), Some(members)).await;
        let contacts = net.everyone_but("alice");
        let error = net.join_with("alice", Options::default(), contacts, None).await.err().unwrap();
        assert_eq!(error.kind, LoginFailure::NotMember);
        assert!(error.message.contains("not a member") && error.message.contains("ask the relay's host to add you"), "{error}");
        net.close().await;
    });
}

#[test]
fn a_relay_that_never_answers_gives_a_readable_error() {
    run(async {
        let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _keep = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((tcp, _)) = listener.accept().await {
                open.push(tcp); // a firewall that drops packets, or something else listening
            }
        });
        let mut target = Target::new(HOST, port, Security::Pinned([0; 32]), *host().public());
        target.timeout = Duration::from_millis(200);
        let error = Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live_contacts(&[]),
            Arc::new(Recorder::default()),
            None,
            Options::default(),
            &target,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(error.message, format!("cannot reach {HOST}:{port}: no answer within 0.2 seconds"));
    });
}

#[test]
fn a_relay_without_tls_gives_a_readable_error() {
    run(async {
        let net = Network::new(&["alice"]).await;
        let target = Target::new(HOST, net.server.port(), Security::Pinned([0; 32]), *host().public());
        let error = Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live_contacts(&[]),
            Arc::new(Recorder::default()),
            None,
            Options::default(),
            &target,
        )
        .await
        .err()
        .unwrap();
        assert!(error.message.starts_with(&format!("cannot reach {HOST}:{}: ", net.server.port())), "{error}");
        net.close().await;
    });
}

#[test]
fn a_relay_that_hangs_up_on_hello_may_need_an_upgrade() {
    // A relay of Chatty 0.6 or older refuses this version's hello by closing the connection.
    run(async {
        let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = FrameReader::new(stream, None);
            let _ = reader.receive().await; // the hello, then hang up
        });
        let target = plain_target(port);
        let error = Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live_contacts(&[]),
            Arc::new(Recorder::default()),
            None,
            Options::default(),
            &target,
        )
        .await
        .err()
        .unwrap();
        assert!(error.kind == LoginFailure::OtherVersion && error.message.contains("everyone has to upgrade"), "{error}");
    });
}

#[test]
fn removing_a_contact_mid_chat_stops_sending_and_receiving() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let contacts = live_contacts(&[("bob", *net.identities["bob"].public())]);
        let (alice, alice_inbox) = net.join_with("alice", Options::default(), contacts.clone(), None).await.unwrap();
        let (bob, _) = net.join("bob", Options::default()).await;
        bob.send(&direct("alice"), "hello").await.unwrap();
        assert_eq!(alice_inbox.next_message().await, ("bob".into(), "hello".into(), None));
        contacts.lock().unwrap().remove("bob"); // e.g. removed in another terminal: key compromised
        let error = alice.send(&direct("bob"), "still there?").await.unwrap_err();
        assert!(error.0.contains("not verified contacts: bob"));
        bob.send(&direct("alice"), "let me in").await.unwrap();
        alice_inbox.wait_for_notice(&["unknown user", "bob"]).await;
        assert!(alice_inbox.no_messages());
        net.close().await;
    });
}

#[test]
fn a_changed_contact_key_discards_the_old_session() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let contacts = live_contacts(&[("bob", *net.identities["bob"].public())]);
        let (alice, alice_inbox) = net.join_with("alice", Options::default(), contacts.clone(), None).await.unwrap();
        let (bob, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "hi").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hi");
        // Alice now trusts a different key for "bob": the session made with
        // the old key must not be used in either direction.
        contacts.lock().unwrap().insert("bob".into(), *Signer::generate().public());
        bob.send(&direct("alice"), "from the old key").await.unwrap();
        alice_inbox.wait_for_notice(&["could not decrypt", "bob"]).await;
        let before = net.spy.ciphers("alice").len();
        alice.send(&direct("bob"), "for the new key only").await.unwrap();
        // Alice re-keys for the new key, which the real Bob cannot answer.
        bob_inbox.wait_for_notice(&["WARNING", "invalid handshake", "alice"]).await;
        sleep(Duration::from_millis(100)).await;
        assert!(alice_inbox.no_messages() && bob_inbox.no_messages());
        assert_eq!(net.spy.ciphers("alice").len(), before);
        net.close().await;
    });
}

#[test]
fn unsent_messages_dropped_by_a_contact_change_are_reported() {
    for remove in [true, false] {
        run(async move {
            let mut net = Network::new(&["alice", "bob"]).await;
            let contacts = live_contacts(&[("bob", *net.identities["bob"].public())]);
            let (alice, alice_inbox) = net.join_with("alice", Options::default(), contacts.clone(), None).await.unwrap();
            let bob = net.identities["bob"].clone();
            let _silent_bob = raw_login(&net, "bob", &bob).await; // never answers
            alice.send(&direct("bob"), "one").await.unwrap();
            alice.send(&direct("bob"), "two").await.unwrap();
            assert!(alice_inbox.notices().is_empty());
            if remove {
                contacts.lock().unwrap().remove("bob");
                assert!(alice.send(&direct("bob"), "three").await.unwrap_err().0.contains("not verified contacts: bob"));
            } else {
                contacts.lock().unwrap().insert("bob".into(), *Signer::generate().public());
                alice.send(&direct("bob"), "three").await.unwrap(); // queued for the new key
            }
            assert!(
                alice_inbox.notices().iter().any(|n| n.contains('2') && n.contains("bob") && n.contains("not sent")),
                "{:?}",
                alice_inbox.notices()
            );
            net.close().await;
        });
    }
}

#[test]
fn the_relay_sees_the_same_size_for_texts_of_different_lengths() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        for text in ["k".to_string(), "see you at eight, and please bring the chocolate cake".repeat(3)] {
            alice.send(&direct("bob"), &text).await.unwrap();
            bob_inbox.next_message().await;
        }
        let sizes: std::collections::BTreeSet<usize> = net
            .spy
            .ciphers("alice")
            .iter()
            .map(|m| match m {
                Message::Cipher { ciphertext, .. } => ciphertext.len(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(sizes.into_iter().collect::<Vec<_>>(), vec![PADDED_SIZES[0] + TAG_SIZE]);
        net.close().await;
    });
}

#[test]
fn an_unpadded_body_is_rejected_as_a_malformed_message() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (_, alice_inbox) = net.join("alice", Options::default()).await;
        let (mut conn, mut session) = raw_session(&net, "bob", "alice").await;
        send_raw(&mut conn, &mut session, "bob", "alice", &text_body("unpadded")).await;
        alice_inbox.wait_for_notice(&["bob", "malformed"]).await;
        assert!(alice_inbox.no_messages());
        send_raw(&mut conn, &mut session, "bob", "alice", &pad(&text_body("padded")).unwrap()).await;
        assert_eq!(alice_inbox.next_message().await, ("bob".into(), "padded".into(), None));
        net.close().await;
    });
}

// --- delivery accounting ----------------------------------------------------------

#[test]
fn a_withheld_last_message_is_reported_as_not_confirmed() {
    // No later message reveals a gap at the end, so only the missing
    // acknowledgement can tell the sender.
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "meet at 8").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "meet at 8");
        net.spy.set(|sender, m| if sender == "alice" && is_cipher_from(&m) { None } else { Some(m) });
        alice.send(&direct("bob"), "bring the documents").await.unwrap();
        alice_inbox.wait_for_notice(&["not confirmed", "bob"]).await;
        let accounting = alice_inbox.accounting();
        assert_eq!(accounting.len(), 1, "{accounting:?}");
        assert!(accounting[0].contains("1 message(s) to bob"));
        assert!(bob_inbox.no_messages() && bob_inbox.notices().is_empty());
        net.close().await;
    });
}

#[test]
fn messages_lost_with_the_connection_are_reported_by_friend() {
    // A relay can hold back the last messages and hang up: they must not look sent.
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol", "dave"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options { ack_delay: Duration::from_millis(50), ..Options::default() }).await;
        let (_, dave_inbox) = net.join("dave", Options { ack_delay: Duration::from_millis(50), ..Options::default() }).await;
        let _silent_carol = raw_login(&net, "carol", &net.identities["carol"].clone()).await; // answers no handshake
        for (friend, inbox) in [("bob", &bob_inbox), ("dave", &dave_inbox)] {
            alice.send(&direct(friend), "hi").await.unwrap();
            assert_eq!(inbox.next_text().await, "hi");
        }
        assert!(until(|| net.spy.ciphers("bob").len() == 1 && net.spy.ciphers("dave").len() == 1).await, "both confirmed it");
        sleep(Duration::from_millis(50)).await;
        net.spy.set(|sender, m| if sender == "alice" && is_cipher_from(&m) { None } else { Some(m) });
        for text in ["running late", "start without me"] {
            alice.send(&direct("bob"), text).await.unwrap();
        }
        alice.send(&direct("carol"), "are you there?").await.unwrap();
        assert!(until(|| offers_from(&net, "alice", Stage::Init).len() == 3).await, "carol was asked, and does not answer");
        net.server.stop().await;
        alice_inbox.wait_for_notice(&["1 message(s) to carol not sent", "the connection ended"]).await;
        let notices = alice_inbox.notices();
        assert!(notices[0].contains("disconnected"), "{notices:?}");
        assert!(notices[1].contains("2 message(s) to bob not confirmed delivered: the connection ended first"), "{notices:?}");
        assert_eq!(notices.len(), 3, "nothing about dave, who confirmed his: {notices:?}");
        net.close().await;
    });
}

#[test]
fn normal_traffic_is_confirmed_without_warnings() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        let (_, carol_inbox) = net.join("carol", fast()).await;
        for i in 0..5 {
            alice.send(&group("friends", &["bob", "carol"]), &format!("hi {i}")).await.unwrap();
            bob.send(&direct("alice"), &format!("yo {i}")).await.unwrap();
        }
        for inbox in [&bob_inbox, &carol_inbox, &alice_inbox] {
            for _ in 0..5 {
                inbox.next_message().await;
            }
        }
        sleep(3 * fast().confirm_timeout).await; // every timer has run out
        for inbox in [&alice_inbox, &bob_inbox, &carol_inbox] {
            assert!(inbox.notices().is_empty() && inbox.no_messages(), "{:?}", inbox.notices());
        }
        net.close().await;
    });
}

#[test]
fn acks_are_never_shown_and_never_acknowledged() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "one message").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "one message");
        assert!(until(|| !net.spy.ciphers("bob").is_empty()).await);
        sleep(10 * fast().ack_delay).await; // long enough for any ack ping-pong
        assert_eq!(net.spy.ciphers("alice").len(), 1); // the text; bob's ack was not acked
        assert_eq!(net.spy.ciphers("bob").len(), 1); // a single idle ack
        assert!(alice_inbox.no_messages() && bob_inbox.no_messages());
        assert!(alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty());
        net.close().await;
    });
}

#[test]
fn a_reply_carries_the_ack_so_no_separate_ack_is_sent() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let slow = Options { ack_delay: Duration::from_millis(300), confirm_timeout: Duration::from_secs(1), ..Options::default() };
        let (alice, alice_inbox) = net.join("alice", slow).await;
        let (bob, bob_inbox) = net.join("bob", slow).await;
        alice.send(&direct("bob"), "pizza?").await.unwrap();
        bob_inbox.next_message().await;
        bob.send(&direct("alice"), "yes").await.unwrap(); // well within bob's ack delay
        alice_inbox.next_message().await;
        sleep(Duration::from_millis(1500)).await; // past every timer: alice idle-acks bob's reply
        assert_eq!(net.spy.ciphers("bob").len(), 1);
        assert_eq!(net.spy.ciphers("alice").len(), 2);
        assert!(alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty());
        net.close().await;
    });
}

#[test]
fn a_forced_rekey_reports_messages_lost_at_the_end_of_the_previous_session() {
    // The relay withholds the tail of the session, then forces a re-key so the
    // counters restart and no later message in the old session reveals the gap.
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", fast()).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "one");
        let dropped = Arc::new(AtomicUsize::new(0));
        let count = dropped.clone();
        net.spy.set(move |sender, m| {
            if sender == "alice" && is_cipher_from(&m) {
                count.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            Some(m)
        });
        alice.send(&direct("bob"), "two").await.unwrap();
        alice.send(&direct("bob"), "three").await.unwrap();
        assert!(until(|| dropped.load(Ordering::SeqCst) == 2).await);
        let mut garbled = false;
        net.spy.set(move |sender, m| match m {
            Message::Cipher { peer, counter, ciphertext } if sender == "alice" && !garbled => {
                garbled = true;
                Some(Message::Cipher { peer, counter, ciphertext: vec![0; ciphertext.len()] })
            }
            m => Some(m),
        });
        alice.send(&direct("bob"), "four").await.unwrap();
        bob_inbox.wait_for_notice(&["could not decrypt"]).await;
        bob_inbox.wait_for_notice(&["previous session", "never delivered"]).await;
        let lost: Vec<String> = bob_inbox.notices().into_iter().filter(|n| n.contains("never delivered")).collect();
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(lost[0].contains("3 message(s) from alice"), "{lost:?}");
        assert!(bob_inbox.no_messages());
        net.close().await;
    });
}

#[test]
fn a_bounced_automatic_ack_does_not_claim_a_message_was_lost() {
    // Bob only received; his automatic ack bounces because Alice already quit.
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", fast()).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "bye").await.unwrap();
        bob_inbox.next_message().await;
        alice.close().await;
        assert!(until(|| !net.server.is_online("alice")).await);
        bob_inbox.wait_for_notice(&["alice", "not online"]).await;
        assert!(!bob_inbox.has_notice(&["not delivered"]));
        net.close().await;
    });
}

#[test]
fn messages_to_an_offline_peer_are_not_also_reported_unconfirmed() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "hi").await.unwrap();
        bob_inbox.next_message().await;
        bob.close().await;
        assert!(until(|| !net.server.is_online("bob")).await);
        alice.send(&direct("bob"), "still there?").await.unwrap();
        alice_inbox.wait_for_notice(&["bob", "not online"]).await;
        sleep(2 * fast().confirm_timeout).await;
        let notices = alice_inbox.notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("not online"));
        net.close().await;
    });
}

// --- periodic re-key --------------------------------------------------------------

/// The handshake messages of `stage` the relay saw from `sender`.
fn offers_from(net: &Network, sender: &str, stage: Stage) -> Vec<Message> {
    let routed = net.spy.routed.lock().unwrap();
    routed.iter().filter(|(s, m)| s == sender && is_offer(m, stage)).map(|(_, m)| m.clone()).collect()
}

fn inits_from(net: &Network, sender: &str) -> usize {
    offers_from(net, sender, Stage::Init).len()
}

#[test]
fn a_rekey_after_n_messages_stops_using_the_old_session() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        // Patient confirmations: what is tested is the re-key, not a slow machine.
        let patient = Options { confirm_timeout: Duration::from_secs(10), ..fast() };
        let (alice, alice_inbox) = net.join("alice", Options { rekey_after_messages: 3, ..patient }).await;
        let (_, bob_inbox) = net.join("bob", patient).await;
        for i in 0..3 {
            alice.send(&direct("bob"), &format!("m{i}")).await.unwrap();
        }
        assert!(until(|| inits_from(&net, "alice") == 2).await); // the first handshake, then the re-key
        assert!(until(|| offers_from(&net, "alice", Stage::Confirm).len() == 2).await);
        sleep(Duration::from_millis(50)).await;
        for i in 3..5 {
            alice.send(&direct("bob"), &format!("m{i}")).await.unwrap();
        }
        for i in 0..5 {
            assert_eq!(bob_inbox.next_text().await, format!("m{i}"));
        }
        // The new session's counters start again at 0: nothing more was sent with the old keys.
        let counters: Vec<u64> = net
            .spy
            .ciphers("alice")
            .iter()
            .map(|m| match m {
                Message::Cipher { counter, .. } => *counter,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(&counters[..5], &[0, 1, 2, 0, 1]);
        assert_eq!((alice_inbox.notices(), bob_inbox.notices()), (vec![], vec![]));
        net.close().await;
    });
}

#[test]
fn a_rekey_after_some_time_in_use() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", Options { rekey_after: Duration::from_millis(200), ..fast() }).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "early").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "early");
        sleep(Duration::from_millis(300)).await;
        assert_eq!(inits_from(&net, "alice"), 1); // only a session in use is re-keyed
        alice.send(&direct("bob"), "later").await.unwrap();
        assert!(until(|| offers_from(&net, "alice", Stage::Confirm).len() == 2).await);
        alice.send(&direct("bob"), "fresh keys").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "later");
        assert_eq!(bob_inbox.next_text().await, "fresh keys");
        // What was written after the pause waited for the new keys.
        assert_eq!(counters(&net, "alice")[..3], [0, 0, 1]);
        assert!(alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty());
        net.close().await;
    });
}

/// The counters of the encrypted messages the relay saw from `sender`: each session starts at 0.
fn counters(net: &Network, sender: &str) -> Vec<u64> {
    let counter = |m: &Message| if let Message::Cipher { counter, .. } = m { *counter } else { unreachable!() };
    net.spy.ciphers(sender).iter().map(counter).collect()
}

/// The relay drops handshakes from alice while the flag is set.
fn block_handshakes(net: &Network) -> Arc<AtomicBool> {
    let blocked = Arc::new(AtomicBool::new(true));
    let block = blocked.clone();
    net.spy.set(move |sender, m| (sender != "alice" || !matches!(m, Message::Offer { .. }) || !block.load(Ordering::SeqCst)).then_some(m));
    blocked
}

#[test]
fn blocking_the_renewal_does_not_keep_the_old_keys_in_use() {
    for idle in [true, false] {
        run(async move {
            let mut net = Network::new(&["alice", "bob"]).await;
            let options = if idle {
                Options { rekey_after: Duration::from_millis(200), ..fast() }
            } else {
                Options { rekey_after_messages: 3, ..fast() }
            };
            let (alice, alice_inbox) = net.join("alice", options).await;
            let (_, bob_inbox) = net.join("bob", fast()).await;
            alice.send(&direct("bob"), "m0").await.unwrap();
            assert_eq!(bob_inbox.next_text().await, "m0");
            let blocked = block_handshakes(&net);
            if idle {
                sleep(Duration::from_millis(300)).await;
            }
            for i in 1..10 {
                alice.send(&direct("bob"), &format!("m{i}")).await.unwrap();
            }
            alice_inbox.wait_for_notice(&["not sent yet", "could not renew the session keys with bob", "Sending again retries"]).await;
            let sent = if idle { 1 } else { 6 };
            assert_eq!(counters(&net, "alice"), (0..sent).collect::<Vec<u64>>());
            // The relay lets the next one through: everything arrives, in order.
            blocked.store(false, Ordering::SeqCst);
            alice.send(&direct("bob"), "m10").await.unwrap();
            for i in 1..=10 {
                assert_eq!(bob_inbox.next_text().await, format!("m{i}"));
            }
            assert!(bob_inbox.notices().is_empty(), "{:?}", bob_inbox.notices());
            net.close().await;
        });
    }
}

#[test]
fn quitting_right_after_a_pause_still_sends_the_last_message() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options { rekey_after: Duration::from_millis(200), ..Options::default() }).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "hi").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hi");
        sleep(Duration::from_millis(300)).await;
        // A slow network: a handshake takes seconds, as over Tor.
        net.spy.set(|_, m| {
            if matches!(m, Message::Offer { .. }) {
                std::thread::sleep(Duration::from_secs(1));
            }
            Some(m)
        });
        alice.send(&direct("bob"), "bye").await.unwrap(); // waits for new keys
        alice.close().await;
        assert_eq!(bob_inbox.next_text().await, "bye");
        net.close().await;
    });
}

/// (More than the parts of files that are on their way at once.)
const UNLIMITED: Limits = Limits {
    rate: 1000.0,
    burst: 1000,
    max_queue_bytes: 1 << 24,
    max_queue_bytes_per_sender: 1 << 24,
    max_total_queue_bytes: 1 << 30,
    ..Limits::DEFAULT
};

#[test]
fn messages_in_flight_during_a_rekey_are_delivered_without_warnings() {
    run(async {
        let mut net = Network::with_limits(&["alice", "bob"], UNLIMITED, None).await;
        let (alice, alice_inbox) = net.join("alice", Options { rekey_after_messages: 2, ..fast() }).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        for i in 0..20 {
            alice.send(&direct("bob"), &format!("m{i}")).await.unwrap();
        }
        for i in 0..20 {
            assert_eq!(bob_inbox.next_text().await, format!("m{i}"));
        }
        sleep(2 * fast().confirm_timeout).await;
        assert!(
            alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty(),
            "{:?} {:?}",
            alice_inbox.notices(),
            bob_inbox.notices()
        );
        net.close().await;
    });
}

#[test]
fn many_messages_across_several_rekeys_both_ways() {
    run(async {
        let mut net = Network::with_limits(&["alice", "bob"], UNLIMITED, None).await;
        let (alice, alice_inbox) = net.join("alice", Options { rekey_after_messages: 3, ..fast() }).await;
        let (bob, bob_inbox) = net.join("bob", Options { rekey_after_messages: 4, ..fast() }).await;
        alice.send(&direct("bob"), "hi").await.unwrap();
        bob_inbox.next_message().await;
        for i in 0..30 {
            // both sides re-key, often at the same moment
            let (to_bob, to_alice, a_text, b_text) = (direct("bob"), direct("alice"), format!("a{i}"), format!("b{i}"));
            let (a, b) = tokio::join!(alice.send(&to_bob, &a_text), bob.send(&to_alice, &b_text));
            a.unwrap();
            b.unwrap();
        }
        for i in 0..30 {
            assert_eq!(bob_inbox.next_text().await, format!("a{i}"));
        }
        for i in 0..30 {
            assert_eq!(alice_inbox.next_text().await, format!("b{i}"));
        }
        sleep(2 * fast().confirm_timeout).await;
        assert!(
            alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty(),
            "{:?} {:?}",
            alice_inbox.notices(),
            bob_inbox.notices()
        );
        assert!(alice_inbox.no_messages() && bob_inbox.no_messages());
        // Both ended on the same session: it still works both ways.
        alice.send(&direct("bob"), "still in sync?").await.unwrap();
        bob.send(&direct("alice"), "yes").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "still in sync?");
        assert_eq!(alice_inbox.next_text().await, "yes");
        net.close().await;
    });
}

#[test]
fn the_old_session_is_not_accepted_after_a_confirmed_rekey() {
    // Someone holding the old session's keys who injects a message through
    // the relay after the re-key is refused at once, not only after the grace
    // period: the peer switched before it confirmed, so nothing can follow.
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let slow = Options { ack_delay: Duration::from_secs(2), confirm_timeout: Duration::from_secs(5), ..Options::default() };
        let (_, bob_inbox) = net.join("bob", Options { old_session_grace: Duration::from_secs(30), ..slow }).await;
        // A raw "alice", so the test holds her session keys (as a thief with a memory snapshot would).
        let (mut conn, mut stolen) = raw_session(&net, "alice", "bob").await;
        send_raw(&mut conn, &mut stolen, "alice", "bob", &pad(&text_body("hello")).unwrap()).await;
        assert_eq!(bob_inbox.next_text().await, "hello");
        // Alice re-keys, as the real alice would.
        let identity = net.identities["alice"].clone();
        let bob_key = *net.identities["bob"].public();
        let who = Between { name: "alice", peer: "bob", key: bob_key, fake_relay: false };
        let mut fresh = raw_handshake(&mut conn.0, &mut conn.1, &identity, &who).await;
        send_raw(&mut conn, &mut stolen, "alice", "bob", &pad(&text_body("forged")).unwrap()).await;
        bob_inbox.wait_for_notice(&["could not decrypt", "alice"]).await;
        assert!(bob_inbox.no_messages());
        let mut body = ChatBody::text("new keys", None).unwrap();
        body.prev_sent = Some(1);
        send_raw(&mut conn, &mut fresh, "alice", "bob", &pad(&body.encode().unwrap()).unwrap()).await;
        assert_eq!(bob_inbox.next_text().await, "new keys");
        net.close().await;
    });
}

#[test]
fn messages_waiting_for_an_unanswered_handshake_are_reported() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let bob = net.identities["bob"].clone();
        let _silent_bob = raw_login(&net, "bob", &bob).await; // never answers
        alice.send(&direct("bob"), "one").await.unwrap();
        alice.send(&direct("bob"), "two").await.unwrap();
        alice_inbox.wait_for_notice(&["2 message(s) to bob not sent yet", "Sending again retries"]).await;
        net.close().await;
    });
}

#[test]
fn a_peer_that_quits_confirms_what_it_received() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let slow_ack = Options { ack_delay: Duration::from_secs(5), confirm_timeout: Duration::from_millis(500), ..Options::default() };
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, bob_inbox) = net.join("bob", slow_ack).await;
        alice.send(&direct("bob"), "see you tomorrow").await.unwrap();
        bob_inbox.next_message().await;
        bob.close().await; // before his ack timer: closing sends the ack it owes
        sleep(Duration::from_millis(800)).await;
        assert!(alice_inbox.accounting().is_empty(), "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

#[test]
fn nothing_is_reported_after_closing() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let bob = net.identities["bob"].clone();
        let _silent_bob = raw_login(&net, "bob", &bob).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        alice.close().await;
        let notices = alice_inbox.notices();
        assert!(notices.last().unwrap().starts_with("1 message(s) to bob not sent: you left"), "{notices:?}");
        sleep(2 * fast().confirm_timeout).await;
        assert_eq!(alice_inbox.notices(), notices);
        net.close().await;
    });
}

// --- files ---------------------------------------------------------------------------

#[test]
fn a_file_travels_whole_and_is_checked() {
    use chatty::files::{FileInbox, InboxLimits, OutgoingFile, MAX_FILE_SIZE};
    run(async {
        let mut net = Network::with_limits(&["alice", "bob"], UNLIMITED, None).await;
        let folder = tempfile::tempdir().unwrap();
        let downloads = folder.path().join("downloads");
        // Not `fast()`: a busy computer takes longer than that to encrypt or save
        // a part, and Alice would renew the keys in the middle of the file.
        let (alice, alice_inbox) = net.join("alice", Options { file_rate: 200.0, file_window: 4, ..Options::default() }).await;
        let contacts = net.everyone_but("bob");
        let make: Box<dyn FnOnce(Arc<Recorder>) -> FileInbox> =
            Box::new(move |recorder| FileInbox::new(downloads, recorder, InboxLimits { keep_free: 0, ..InboxLimits::default() }));
        let (_, bob_inbox) = net.join_with("bob", Options::default(), contacts, Some(make)).await.unwrap();
        // More parts than the window: the last one waits for a confirmation.
        let size = 4 * chatty::files::CHUNK_SIZE + 1000;
        let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        let source = folder.path().join("holiday.jpg");
        std::fs::write(&source, &data).unwrap();
        let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
        let mut progress = 0;
        alice.send_file(&direct("bob"), file.parts().unwrap(), |_| progress += 1).await.unwrap();
        assert_eq!(progress, 5);
        let arrived = until(|| !bob_inbox.files.lock().unwrap().is_empty()).await;
        assert!(
            arrived,
            "Alice was told {:?}, Bob {:?}, the relay says {:?}",
            alice_inbox.notices(),
            bob_inbox.notices(),
            net.relay_log.lock().unwrap()
        );
        let (sender, name, size, path, group) = bob_inbox.files.lock().unwrap()[0].clone();
        assert_eq!((sender.as_str(), name.as_str(), size, group), ("alice", "holiday.jpg", size, None));
        assert_eq!(std::fs::read(path).unwrap(), data);
        // Every part looked the same to the relay, the short last one too.
        let sizes: std::collections::BTreeSet<usize> = net
            .spy
            .ciphers("alice")
            .iter()
            .map(|m| match m {
                Message::Cipher { ciphertext, .. } => ciphertext.len(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(sizes.into_iter().collect::<Vec<_>>(), vec![chatty::protocol::MAX_CIPHERTEXT]);
        net.close().await;
    });
}

/// Bob takes no more: Alice stops sending, and is not told why.
#[test]
fn whoever_sends_a_file_that_is_refused_is_told_but_not_why() {
    use chatty::files::{FileInbox, InboxLimits, OutgoingFile, SentLately, MAX_FILE_SIZE};
    run(async {
        let mut net = Network::with_limits(&["alice", "bob"], UNLIMITED, None).await;
        let folder = tempfile::tempdir().unwrap();
        let downloads = folder.path().join("downloads");
        let (alice, alice_inbox) = net.join("alice", Options { file_rate: 200.0, file_window: 4, ..Options::default() }).await;
        let contacts = net.everyone_but("bob");
        let history = SentLately::default();
        let counts = history.clone();
        let make: Box<dyn FnOnce(Arc<Recorder>) -> FileInbox> = Box::new(move |recorder| {
            let limits = InboxLimits { keep_free: 0, while_locked: 2 * chatty::files::CHUNK_SIZE, ..InboxLimits::default() };
            FileInbox::new(downloads, recorder, limits).counting_in(counts)
        });
        let (_bob, bob_inbox) = net.join_with("bob", Options::default(), contacts, Some(make)).await.unwrap();
        history.lock().unwrap().set_locked(true);
        let send = async |name: &str, size: u64| {
            let source = folder.path().join(name);
            std::fs::write(&source, vec![7; size as usize]).unwrap();
            let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
            let mut parts = 0;
            (alice.send_file(&direct("bob"), file.parts().unwrap(), |_| parts += 1).await, parts)
        };
        let words = |text: &str| !text.contains("lock") && !text.contains("save") && text.contains("bob takes no more files right now");
        send("fits.bin", 2 * chatty::files::CHUNK_SIZE).await.0.unwrap();
        assert!(until(|| !bob_inbox.files.lock().unwrap().is_empty()).await);
        // A long one stops on the way. A short one is sent whole before the answer comes, and its name is forgotten by then.
        let (result, parts) = send("long.bin", 40 * chatty::files::CHUNK_SIZE).await;
        let error = result.unwrap_err().to_string();
        assert!(words(&error) && parts < 20, "{error}, after {parts} parts");
        bob_inbox.wait_for_notice(&["did not save long.bin from alice", "while it is locked"]).await;
        send("short.bin", 10).await.0.unwrap();
        alice_inbox.wait_for_notice(&["bob did not get a file that you sent"]).await;
        assert!(alice_inbox.notices().iter().all(|notice| !notice.contains(".bin") && (!notice.contains("did not get") || words(notice))));
        // Bob is back.
        history.lock().unwrap().set_locked(false);
        send("later.bin", 10).await.0.unwrap();
        assert!(until(|| bob_inbox.files.lock().unwrap().len() == 2).await);
        net.close().await;
    });
}

#[test]
fn a_file_to_someone_who_does_not_answer_holds_up_no_other_file() {
    use chatty::files::{FileInbox, InboxLimits, OutgoingFile, MAX_FILE_SIZE};
    run(async {
        let mut net = Network::with_limits(&["alice", "bob", "carol"], UNLIMITED, None).await;
        let folder = tempfile::tempdir().unwrap();
        let downloads = folder.path().join("downloads");
        // One part at a time, so each waits for the one before to be confirmed.
        let options = Options { file_rate: 200.0, file_window: 1, ack_delay: fast().ack_delay, ..Options::default() };
        let (alice, _) = net.join("alice", options).await;
        let carol = net.identities["carol"].clone();
        let _silent_carol = raw_login(&net, "carol", &carol).await;
        let make: Box<dyn FnOnce(Arc<Recorder>) -> FileInbox> =
            Box::new(move |recorder| FileInbox::new(downloads, recorder, InboxLimits { keep_free: 0, ..InboxLimits::default() }));
        let contacts = net.everyone_but("bob");
        // (on a busy computer the handshake takes longer than `fast` allows)
        let patient = Options { ack_delay: fast().ack_delay, ..Options::default() };
        let (_bob, bob_inbox) = net.join_with("bob", patient, contacts, Some(make)).await.unwrap();
        let source = folder.path().join("holiday.jpg");
        std::fs::write(&source, vec![7; 2 * chatty::files::CHUNK_SIZE as usize + 1000]).unwrap();
        let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
        let (to_carol, to_bob) = (direct("carol"), direct("bob"));
        let carols = alice.send_file(&to_carol, file.parts().unwrap(), |_| ());
        let bobs = async {
            sleep(Duration::from_millis(300)).await; // Carol's second part waits by now
            alice.send_file(&to_bob, file.parts().unwrap(), |_| ()).await
        };
        tokio::select! {
            result = carols => panic!("Carol confirmed nothing: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(30), bobs) => result.expect("Bob's file waits for Carol's").unwrap(),
        }
        assert!(until(|| !bob_inbox.files.lock().unwrap().is_empty()).await, "{:?}", bob_inbox.notices());
        net.close().await;
    });
}

#[test]
fn a_group_text_reaches_the_others_when_one_cannot_be_sent_it() {
    run(async {
        let mut net = Network::with_limits(&["alice", "bob", "carol"], UNLIMITED, None).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let (_bob, bob_inbox) = net.join("bob", Options::default()).await;
        let carol = net.identities["carol"].clone();
        let _silent_carol = raw_login(&net, "carol", &carol).await;
        let mut sent = 0; // to Carol, who never answers, until no more can wait for her
        while alice.send(&direct("carol"), "hello?").await.is_ok() {
            sent += 1;
            assert!(sent < 10_000);
        }
        alice.send(&group("friends", &["carol", "bob"]), "dinner at 8").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "dinner at 8");
        alice_inbox.wait_for_notice(&["not sent to carol", "The others in the group were sent it"]).await;
        net.close().await;
    });
}

#[test]
fn what_a_relay_or_a_friend_can_repeat_is_shown_a_few_times() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await;
        for n in 0..50 {
            relay.send(&Message::Error { reason: format!("trouble {n}") }).await;
            relay.send(&Message::Undeliverable { peer: format!("nobody{n}") }).await;
            let (counter, ciphertext) = session.encrypt(&text_body("unpadded"), &ad("alice", "bob")).unwrap();
            relay.send(&Message::Cipher { peer: "alice".into(), counter, ciphertext }).await;
        }
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("the end", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "the end");
        let notices = relay.recorder.notices();
        for kind in ["the relay says", "malformed"] {
            let shown: Vec<_> = notices.iter().filter(|n| n.contains(kind)).collect();
            assert!(shown.len() == 5 && shown[4].contains("not shown for a minute"), "{shown:?}");
        }
        assert!(!relay.recorder.has_notice(&["nobody"]), "bob has no contact of that name: {notices:?}");
    });
}

/// The next part of a file that arrives at alice: its counter.
async fn next_part(relay: &mut FakeRelay) -> u64 {
    match tokio::time::timeout(TIMEOUT, relay.reader.receive()).await {
        Ok(Ok(Message::Cipher { counter, .. })) => counter,
        other => panic!("no part of the file: {other:?}"),
    }
}

#[test]
fn only_so_much_of_a_file_is_on_the_way_as_arrives_soon() {
    // More would keep a renewal of the keys waiting on a slow connection, until
    // it all looks withheld and the file is lost.
    use chatty::files::{OutgoingFile, CHUNK_SIZE, MAX_FILE_SIZE};
    run(async {
        let alice = Signer::generate();
        let soon = Duration::from_secs(3);
        let options = Options { confirm_timeout: 6 * soon, ..Options::default() };
        let mut relay = bob_on_a_fake_relay(&alice, options).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let folder = tempfile::tempdir().unwrap();
        let source = folder.path().join("film.mkv");
        std::fs::write(&source, vec![7; 20 * CHUNK_SIZE as usize]).unwrap();
        let bob = relay.client.clone();
        tokio::spawn(async move {
            let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
            let _ = bob.send_file(&direct("alice"), file.parts().unwrap(), |_| ()).await;
        });
        let mut session = raw_answer(&mut relay.reader, &mut relay.writer, &alice, &who).await;
        // Two at first, to see how fast they arrive. They take so long that two more are enough.
        for wait in [soon * 3 / 2, Duration::ZERO] {
            next_part(&mut relay).await;
            let acked = Some(next_part(&mut relay).await);
            assert!(relay.next().await.is_none(), "more than two parts are on the way");
            sleep(wait).await;
            relay.send(&cipher_from_alice(&mut session, &ChatBody { acked, ..ChatBody::ack() })).await;
        }
        // Those were fast.
        for _ in 0..3 {
            next_part(&mut relay).await;
        }
    });
}

// --- a relay that claims a peer went offline -------------------------------------

fn cipher_from_alice(session: &mut Session, body: &ChatBody) -> Message {
    let (counter, ciphertext) = session.encrypt(&pad(&body.encode().unwrap()).unwrap(), &ad("alice", "bob")).unwrap();
    Message::Cipher { peer: "alice".into(), counter, ciphertext }
}

async fn bob_on_a_fake_relay(alice: &Signer, options: Options) -> FakeRelay {
    FakeRelay::start("bob", Arc::new(Signer::generate()), &[("alice", *alice.public())], options).await
}

#[test]
fn a_forged_undeliverable_and_a_replayed_init_install_nothing() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let bob_key = relay.key();
        let (mut handshake, init) = Handshake::initiate(&alice, bob_key, context("alice", "bob")).unwrap();
        relay.send(&init_message("alice", &init)).await;
        let reply = next_reply(&mut relay.reader).await;
        let (mut session, confirm) = handshake.complete(&alice, &reply).unwrap();
        relay.send(&confirm_message("alice", &confirm)).await;
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("one", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "one");
        // The relay claims alice went offline, then replays her Init and Confirm.
        relay.send(&Message::Undeliverable { peer: "alice".into() }).await;
        relay.send(&init_message("alice", &init)).await;
        relay.send(&confirm_message("alice", &confirm)).await;
        // Bob answers the Init (with a fresh key), but the old Confirm does not confirm that.
        assert_eq!(next_reply(&mut relay.reader).await.answers, init.hash());
        // The session was not replaced: alice's next message in it still arrives.
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("two", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "two");
        sleep(Duration::from_millis(100)).await;
        assert!(!relay.recorder.has_notice(&["impersonating"]), "{:?}", relay.recorder.notices());
    });
}

#[test]
fn an_old_init_played_back_does_not_hold_up_a_rekey() {
    // A relay that wants bob to keep his keys plays back an Init that alice
    // signed long ago, again and again: he answers it, but renews all the same.
    for bob_is_lower in [false, true] {
        run(async {
            let bob = Arc::new(Signer::generate());
            let alice = loop {
                let alice = Signer::generate();
                if (bob.public().raw() < alice.public().raw()) == bob_is_lower {
                    break alice;
                }
            };
            let options = Options { rekey_after_messages: 2, ..fast() };
            let mut relay = FakeRelay::start("bob", bob, &[("alice", *alice.public())], options).await;
            let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
            let (_, old) = Handshake::initiate(&alice, relay.key(), context("alice", "bob")).unwrap();
            raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await;
            relay.send(&init_message("alice", &old)).await;
            next_reply(&mut relay.reader).await;
            for text in ["one", "two"] {
                relay.client.send(&direct("alice"), text).await.unwrap();
            }
            next_init(&mut relay.reader).await;
            // Withheld, it is reported, whatever else the relay sends.
            for _ in 0..4 {
                relay.send(&init_message("alice", &old)).await;
                sleep(fast().confirm_timeout / 3).await;
            }
            relay.recorder.wait_for_notice(&["could not renew the session keys with alice"]).await;
            // The next one goes through, if the relay lets it.
            relay.client.send(&direct("alice"), "three").await.unwrap();
            relay.send(&init_message("alice", &old)).await;
            let mut session = raw_answer(&mut relay.reader, &mut relay.writer, &alice, &who).await;
            relay.send(&cipher_from_alice(&mut session, &ChatBody::text("new keys", None).unwrap())).await;
            assert_eq!(relay.recorder.next_text().await, "new keys");
        });
    }
}

/// What bob is told when alice re-keys after the relay withheld her third
/// message, with or without a forged "alice went offline" in between.
fn notices_after_a_withheld_tail(forge: bool) -> Vec<String> {
    let mut notices = vec![];
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let alice_to_bob = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &alice_to_bob).await;
        for i in 0..3 {
            let message = cipher_from_alice(&mut session, &ChatBody::text(&format!("m{i}"), None).unwrap());
            if i < 2 {
                relay.send(&message).await; // the third is withheld
            }
        }
        relay.recorder.next_text().await;
        relay.recorder.next_text().await;
        if forge {
            relay.send(&Message::Undeliverable { peer: "alice".into() }).await;
        }
        // Alice re-keys; her first message in the new session says she sent 3 in the previous one.
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &alice_to_bob).await;
        let mut body = ChatBody::text("hello again", None).unwrap();
        (body.prev_sent, body.acked) = (Some(3), Some(1));
        relay.send(&cipher_from_alice(&mut session, &body)).await;
        assert_eq!(relay.recorder.next_text().await, "hello again");
        sleep(Duration::from_millis(100)).await;
        notices = relay.recorder.notices();
    });
    notices
}

#[test]
fn a_forged_undeliverable_does_not_hide_withheld_messages() {
    for forge in [false, true] {
        let notices = notices_after_a_withheld_tail(forge);
        assert!(notices.iter().any(|n| n.contains("1 message(s) from alice in the previous session were never delivered")), "{notices:?}");
    }
}

// --- handshakes a relay delays, replays or moves ------------------------------------

#[test]
fn an_old_init_replayed_to_a_restarted_peer_installs_nothing() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, _) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        assert_eq!(net.listeners["bob"].next_text().await, "one");
        let old_init = offers_from(&net, "alice", Stage::Init).remove(0);
        bob.close().await; // Bob restarts: he remembers no handshake
        assert!(until(|| !net.server.is_online("bob")).await);
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        bob.send(&direct("alice"), "back again").await.unwrap();
        assert_eq!(alice_inbox.next_text().await, "back again");
        // The relay kept Alice's Init from before the restart, and replays it.
        let replies = offers_from(&net, "bob", Stage::Reply).len();
        net.server.inject("alice", &old_init);
        assert!(until(|| offers_from(&net, "bob", Stage::Reply).len() == replies + 1).await, "Bob answers");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(offers_from(&net, "alice", Stage::Confirm).len(), 1, "only the first handshake was Alice's");
        // The session Bob had still works, both ways.
        alice.send(&direct("bob"), "still here").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "still here");
        bob.send(&direct("alice"), "me too").await.unwrap();
        assert_eq!(alice_inbox.next_text().await, "me too");
        sleep(2 * fast().confirm_timeout).await;
        assert!(bob_inbox.notices().is_empty(), "{:?}", bob_inbox.notices());
        assert!(!alice_inbox.has_notice(&["impersonating"]), "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

#[test]
fn a_delayed_init_does_not_disturb_a_working_session() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let withheld = Arc::new(Mutex::new(None));
        let (keep, mut inits) = (withheld.clone(), 0);
        net.spy.set(move |sender, m| {
            if sender == "alice" && is_offer(&m, Stage::Init) {
                inits += 1;
                if inits == 2 {
                    *keep.lock().unwrap() = Some(m); // the relay holds back Alice's first re-key
                    return None;
                }
            }
            Some(m)
        });
        let (alice, alice_inbox) = net.join("alice", Options { rekey_after_messages: 2, ..fast() }).await;
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        alice.send(&direct("bob"), "two").await.unwrap(); // the re-key is due
        alice_inbox.wait_for_notice(&["could not renew the session keys with bob"]).await;
        alice.send(&direct("bob"), "three").await.unwrap(); // re-keys again, unhindered
        assert!(until(|| offers_from(&net, "alice", Stage::Confirm).len() == 2).await);
        for text in ["one", "two", "three"] {
            assert_eq!(bob_inbox.next_text().await, text);
        }
        // Now the relay delivers the old Init.
        let init = withheld.lock().unwrap().take().expect("withheld");
        let confirms = offers_from(&net, "alice", Stage::Confirm).len();
        net.server.inject("alice", &init);
        assert!(until(|| offers_from(&net, "bob", Stage::Reply).len() == 3).await, "Bob answers");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(offers_from(&net, "alice", Stage::Confirm).len(), confirms, "Alice confirmed an answer to her old Init");
        alice.send(&direct("bob"), "four").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "four");
        bob.send(&direct("alice"), "five").await.unwrap();
        assert_eq!(alice_inbox.next_text().await, "five");
        sleep(2 * fast().confirm_timeout).await;
        assert!(bob_inbox.notices().is_empty(), "{:?}", bob_inbox.notices());
        assert_eq!(alice_inbox.notices().len(), 1, "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

#[test]
fn an_init_made_for_another_relay_is_refused() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        // Signed by the real alice, for the real bob, but on a relay called "a".
        let elsewhere = Context { relay: "a".into(), ..context("alice", "bob") };
        let (_, init) = Handshake::initiate(&alice, relay.key(), elsewhere).unwrap();
        relay.send(&init_message("alice", &init)).await;
        relay.recorder.wait_for_notice(&["invalid handshake", "alice"]).await;
        assert_eq!(relay.next().await, None, "bob answered an Init made for another relay");
        // The same, made for this relay, is answered.
        let (_, init) = Handshake::initiate(&alice, relay.key(), context("alice", "bob")).unwrap();
        relay.send(&init_message("alice", &init)).await;
        assert!(is_offer(&relay.next().await.expect("an answer"), Stage::Reply));
    });
}

#[test]
fn a_late_genuine_reply_is_not_called_impersonation() {
    run(async {
        let alice = Signer::generate();
        let options = Options { confirm_timeout: Duration::from_millis(300), ..Options::default() };
        let mut relay = bob_on_a_fake_relay(&alice, options).await;
        let alice_with_bob = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        relay.client.send(&direct("alice"), "one").await.unwrap();
        let init = next_init(&mut relay.reader).await;
        let (_, late) = Responder::respond(&alice, relay.key(), context("alice", "bob"), &init).unwrap();
        // The relay withholds alice's answer until bob gave up and started again.
        relay.recorder.wait_for_notice(&["not sent yet"]).await;
        relay.client.send(&direct("alice"), "two").await.unwrap();
        relay.send(&reply_message("alice", &late)).await;
        let mut session = raw_answer(&mut relay.reader, &mut relay.writer, &alice, &alice_with_bob).await;
        // Bob confirmed only the real answer, and sends what waited.
        for text in ["one", "two"] {
            let Some(Message::Cipher { counter, ciphertext, .. }) = relay.next().await else { panic!("no message") };
            let body = session.decrypt(counter, &ciphertext, &ad("bob", "alice")).unwrap();
            assert_eq!(ChatBody::decode(&chatty::chats::unpad(&body).unwrap()).unwrap().text.as_deref(), Some(text));
        }
        assert!(!relay.recorder.has_notice(&["impersonating"]), "{:?}", relay.recorder.notices());
    });
}

/// Bob and alice start a handshake at the same moment: the side with the
/// lower key stays the initiator, the other answers it.
#[test]
fn a_simultaneous_start_settles_on_one_handshake() {
    for bob_is_lower in [false, true] {
        run(async move {
            let alice = Signer::generate();
            let mut relay = loop {
                let relay = bob_on_a_fake_relay(&alice, Options::default()).await;
                if (relay.key().raw() < alice.public().raw()) == bob_is_lower {
                    break relay;
                }
                relay.client.close().await;
            };
            relay.client.send(&direct("alice"), "hello").await.unwrap();
            let bob_init = next_init(&mut relay.reader).await;
            // Alice's Init crosses bob's.
            let (mut handshake, init) = Handshake::initiate(&alice, relay.key(), context("alice", "bob")).unwrap();
            relay.send(&init_message("alice", &init)).await;
            let mut session = if bob_is_lower {
                // Bob ignores alice's Init; alice (higher) answers his.
                assert_eq!(relay.next().await, None, "the lower side answered");
                let (mut responder, reply) = Responder::respond(&alice, relay.key(), context("alice", "bob"), &bob_init).unwrap();
                relay.send(&reply_message("alice", &reply)).await;
                let confirm = next_confirm(&mut relay.reader).await;
                responder.confirm(&confirm).unwrap()
            } else {
                // Bob gives up his Init and answers alice's.
                let reply = next_reply(&mut relay.reader).await;
                let (session, confirm) = handshake.complete(&alice, &reply).unwrap();
                relay.send(&confirm_message("alice", &confirm)).await;
                session
            };
            let Some(Message::Cipher { counter, ciphertext, .. }) = relay.next().await else { panic!("no message") };
            let body = session.decrypt(counter, &ciphertext, &ad("bob", "alice")).unwrap();
            assert_eq!(ChatBody::decode(&chatty::chats::unpad(&body).unwrap()).unwrap().text.as_deref(), Some("hello"));
            assert!(relay.recorder.notices().is_empty(), "{:?}", relay.recorder.notices());
        });
    }
}

#[test]
fn two_clients_starting_at_once_converge() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (bob, bob_inbox) = net.join("bob", fast()).await;
        let (to_bob, to_alice) = (direct("bob"), direct("alice"));
        let (a, b) = tokio::join!(alice.send(&to_bob, "hi bob"), bob.send(&to_alice, "hi alice"));
        a.unwrap();
        b.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hi bob");
        assert_eq!(alice_inbox.next_text().await, "hi alice");
        for i in 0..3 {
            alice.send(&to_bob, &format!("a{i}")).await.unwrap();
            bob.send(&to_alice, &format!("b{i}")).await.unwrap();
            assert_eq!(bob_inbox.next_text().await, format!("a{i}"));
            assert_eq!(alice_inbox.next_text().await, format!("b{i}"));
        }
        sleep(2 * fast().confirm_timeout).await;
        assert!(
            alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty(),
            "{:?} {:?}",
            alice_inbox.notices(),
            bob_inbox.notices()
        );
        net.close().await;
    });
}

// --- a relay that floods ------------------------------------------------------------

#[test]
fn a_flood_of_forged_messages_gives_one_warning_and_one_rekey() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let alice_to_bob = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &alice_to_bob).await;
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("hi", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "hi");
        // Each claims a counter far ahead, to cost the most work.
        let forged = Message::Cipher { peer: "alice".into(), counter: Session::MAX_SKIP, ciphertext: vec![0; PADDED_SIZES[0] + TAG_SIZE] };
        let flood = async {
            for _ in 0..2000 {
                relay.writer.send(&forged).await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(20), flood).await.expect("the client stopped reading for good");
        let mut inits = 0;
        while let Some(message) = relay.next().await {
            inits += is_offer(&message, Stage::Init) as usize;
        }
        assert_eq!(inits, 1, "one re-key");
        let warnings: Vec<String> = relay.recorder.notices().into_iter().filter(|n| n.contains("could not decrypt")).collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // The real session still works.
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("still here", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "still here");
    });
}

#[test]
fn a_flood_of_handshakes_is_answered_at_a_pace_and_the_newest_wins() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let mut newest = None;
        for _ in 0..500 {
            let (handshake, init) = Handshake::initiate(&alice, relay.key(), context("alice", "bob")).unwrap();
            relay.send(&init_message("alice", &init)).await;
            newest = Some((handshake, init));
        }
        let (mut handshake, init) = newest.unwrap();
        let mut answers = 0;
        let reply = loop {
            let reply = next_reply(&mut relay.reader).await;
            answers += 1;
            if reply.answers == init.hash() {
                break reply;
            }
        };
        assert!(answers < 30, "{answers} answers");
        // It is a handshake like any other.
        let (mut session, confirm) = handshake.complete(&alice, &reply).unwrap();
        relay.send(&confirm_message("alice", &confirm)).await;
        relay.send(&cipher_from_alice(&mut session, &ChatBody::text("hi", None).unwrap())).await;
        assert_eq!(relay.recorder.next_text().await, "hi");
        assert!(relay.recorder.notices().is_empty(), "{:?}", relay.recorder.notices());
    });
}

#[test]
fn a_flood_of_file_parts_is_confirmed_at_a_pace() {
    use chatty::files::{OutgoingFile, MAX_FILE_SIZE};
    run(async {
        let alice = Signer::generate();
        let mut relay =
            bob_on_a_fake_relay(&alice, Options { ack_delay: Duration::from_secs(20), file_ack_rate: 4.0, ..Options::default() }).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await;
        let folder = tempfile::tempdir().unwrap();
        let source = folder.path().join("a.txt");
        std::fs::write(&source, "small").unwrap();
        let part = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap().parts().unwrap().next().unwrap().unwrap();
        let plaintext = seal_body(&ChatBody::file(part, None).unwrap()).unwrap();
        let started = tokio::time::Instant::now();
        for _ in 0..20 {
            let (counter, ciphertext) = session.encrypt(&plaintext, &ad("alice", "bob")).unwrap();
            relay.send(&Message::Cipher { peer: "alice".into(), counter, ciphertext }).await;
            // each is a last part, confirmed at once
        }
        let (mut acked, mut acks) = (None, 0);
        while acked != Some(19) {
            let message = tokio::time::timeout(TIMEOUT, relay.reader.receive()).await.expect("the rest is confirmed later").unwrap();
            if let Message::Cipher { counter, ciphertext, .. } = message {
                let body = session.decrypt(counter, &ciphertext, &ad("bob", "alice")).unwrap();
                acked = open_body(&body).unwrap().acked;
                acks += 1;
            }
        }
        let allowed = 5 + (started.elapsed().as_secs_f64() * 4.0) as usize;
        assert!(acks <= allowed, "{acks} acks, {allowed} allowed");
    });
}

/// The relay keeps alice's Inits, to pass them on later.
fn withhold_inits(net: &Network) -> Arc<Mutex<Vec<Message>>> {
    let withheld = Arc::new(Mutex::new(Vec::new()));
    let keep = withheld.clone();
    net.spy.set(move |sender, m| {
        if sender == "alice" && is_offer(&m, Stage::Init) {
            keep.lock().unwrap().push(m);
            return None;
        }
        Some(m)
    });
    withheld
}

#[test]
fn friends_who_let_messages_pile_up_and_then_all_answer_cannot_end_the_chat() {
    run(async {
        let friends = ["a", "b", "c", "d", "e"];
        let mut net = Network::new(&["alice", "a", "b", "c", "d", "e"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let withheld = withhold_inits(&net);
        let mut inboxes = Vec::new();
        for name in friends {
            inboxes.push(net.join(name, Options::default()).await.1);
        }
        for i in 0..90 {
            alice.send(&group("all", &friends), &format!("m{i}")).await.unwrap();
        }
        assert!(until(|| withheld.lock().unwrap().len() == friends.len()).await);
        let started = tokio::time::Instant::now();
        for init in withheld.lock().unwrap().iter() {
            net.server.inject("alice", init);
        }
        sleep(Duration::from_secs(1)).await;
        assert!(!alice.is_closed(), "{:?}", alice_inbox.notices());
        let sent = net.spy.ciphers("alice").len();
        let allowed = 110 + (started.elapsed().as_secs_f64() * 20.0) as usize;
        assert!(sent <= allowed, "{sent} at once, {allowed} allowed");
        // In order, also what is written meanwhile.
        alice.send(&direct("a"), "last").await.unwrap();
        for i in 0..90 {
            assert_eq!(inboxes[0].next_text().await, format!("m{i}"));
        }
        assert_eq!(inboxes[0].next_text().await, "last");
        net.close().await;
    });
}

#[test]
fn a_flood_while_closing_is_not_confirmed_message_by_message() {
    run(async {
        let alice = Signer::generate();
        let carol = Signer::generate();
        let contacts = [("alice", *alice.public()), ("carol", *carol.public())];
        let mut relay = FakeRelay::start("bob", Arc::new(Signer::generate()), &contacts, Options::default()).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let mut session = raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await;
        relay.client.send(&direct("carol"), "waits").await.unwrap(); // carol never answers
        let client = relay.client.clone();
        let closing = tokio::spawn(async move { client.close().await });
        for _ in 0..100 {
            relay.send(&cipher_from_alice(&mut session, &ChatBody::text("x", None).unwrap())).await;
        }
        closing.await.unwrap();
        let mut acks = 0;
        while let Ok(message) = relay.reader.receive().await {
            acks += is_cipher_from(&message) as usize;
        }
        assert!((1..=4).contains(&acks), "{acks} acks");
    });
}

#[test]
fn a_session_can_be_set_up_before_the_first_message() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, alice_inbox) = net.join("alice", fast()).await;
        let (_, bob_inbox) = net.join("bob", fast()).await;
        let carol = net.identities["carol"].clone();
        let _silent_carol = raw_login(&net, "carol", &carol).await;
        for name in ["bob", "carol"] {
            alice.start_session(name).await.unwrap();
        }
        assert!(alice.start_session("nobody").await.is_err());
        assert!(until(|| offers_from(&net, "alice", Stage::Confirm).len() == 1).await);
        alice.start_session("bob").await.unwrap(); // there is one
        alice.send(&direct("bob"), "hi").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hi");
        sleep(2 * fast().confirm_timeout).await;
        assert_eq!(inits_from(&net, "alice"), 2);
        assert!(alice_inbox.notices().is_empty(), "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

// --- nothing is lost in silence -----------------------------------------------------

/// How many messages the notices say were not sent or not confirmed.
fn reported(recorder: &Recorder) -> usize {
    let count = |n: &String| n.split(' ').next().and_then(|n| n.parse::<usize>().ok());
    recorder.notices().iter().filter(|n| n.contains("not confirmed") || n.contains("not sent")).filter_map(count).sum()
}

#[test]
fn what_waited_for_a_session_is_reported_when_the_connection_fails_midway() {
    run(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind((HOST.parse::<std::net::IpAddr>().unwrap(), 0).into()).unwrap();
        let alice = Signer::generate();
        let options = Options { write_timeout: Duration::from_millis(500), ..Options::default() };
        let contacts = [("alice", *alice.public())];
        let mut relay = FakeRelay::start_on(socket.listen(1).unwrap(), "bob", Arc::new(Signer::generate()), &contacts, options).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        let large = "\u{1f600}".repeat(chatty::chats::MAX_TEXT);
        for _ in 0..60 {
            relay.client.send(&direct("alice"), &large).await.unwrap(); // queued: there is no session yet
        }
        raw_answer(&mut relay.reader, &mut relay.writer, &alice, &who).await; // and then the relay reads no more
        assert!(wait_long_for(|| relay.client.is_closed()).await);
        assert_eq!(reported(&relay.recorder), 60, "{:?}", relay.recorder.notices());
    });
}

#[test]
fn a_link_closed_with_a_report_says_what_was_not_confirmed() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options { ack_delay: Duration::from_secs(20), ..Options::default() }).await;
        let carol = net.identities["carol"].clone();
        let _silent_carol = raw_login(&net, "carol", &carol).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "one");
        alice.send(&direct("carol"), "two").await.unwrap();
        alice.close_and_report().await;
        let notices = alice_inbox.notices();
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(notices[0].starts_with("1 message(s) to bob not confirmed delivered"), "{notices:?}");
        assert!(notices[1].starts_with("1 message(s) to carol not sent"), "{notices:?}");
        net.close().await;
    });
}

#[test]
fn a_link_closed_by_force_is_reported_too() {
    run(async {
        let (relay, _session) = bob_with_a_session_on_a_stingy_relay(Options::default()).await; // writes wait 30 s
        send_many_large_messages(&relay.client);
        sleep(Duration::from_secs(2)).await; // a write waits
        relay.client.close_and_report().await;
        assert!(until(|| reported(&relay.recorder) > 1).await, "{:?}", relay.recorder.notices());
    });
}

#[test]
fn what_waits_is_reported_when_closing_by_force() {
    run(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind((HOST.parse::<std::net::IpAddr>().unwrap(), 0).into()).unwrap();
        let (alice, carol) = (Signer::generate(), Signer::generate());
        let contacts = [("alice", *alice.public()), ("carol", *carol.public())];
        let bob = Arc::new(Signer::generate());
        let mut relay = FakeRelay::start_on(socket.listen(1).unwrap(), "bob", bob, &contacts, Options::default()).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await;
        relay.client.send(&direct("carol"), "waits").await.unwrap();
        send_many_large_messages(&relay.client);
        sleep(Duration::from_secs(2)).await; // a write waits
        relay.client.close().await;
        relay.recorder.wait_for_notice(&["1 message(s) to carol not sent"]).await;
    });
}

#[test]
fn nothing_that_waits_goes_to_a_contact_who_was_removed() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let friends = ["bob", "carol"];
        let contacts = live_contacts(&friends.map(|name| (name, *net.identities[name].public())));
        let (alice, alice_inbox) = net.join_with("alice", Options::default(), contacts.clone(), None).await.unwrap();
        let withheld = withhold_inits(&net);
        let quiet = Options { ack_delay: Duration::from_secs(60), confirm_timeout: Duration::from_secs(600), ..Options::default() };
        for name in friends {
            net.join(name, quiet).await;
        }
        for i in 0..90 {
            alice.send(&group("all", &friends), &format!("m{i}")).await.unwrap();
            // more than goes out at once
        }
        assert!(until(|| withheld.lock().unwrap().len() == 2).await);
        for init in withheld.lock().unwrap().iter() {
            net.server.inject("alice", init);
        }
        assert!(until(|| net.spy.ciphers("alice").len() >= 100).await);
        contacts.lock().unwrap().clear();
        alice_inbox.wait_for_notice(&["queued message(s)", "were not sent", "removed or changed"]).await;
        sleep(Duration::from_millis(200)).await;
        let sent = net.spy.ciphers("alice").len();
        sleep(Duration::from_secs(1)).await;
        assert_eq!(net.spy.ciphers("alice").len(), sent);
        assert_eq!(sent + reported_queued(&alice_inbox), 180, "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

/// How many messages the notices say were dropped with a contact's key.
fn reported_queued(recorder: &Recorder) -> usize {
    recorder
        .notices()
        .iter()
        .filter(|n| n.contains("queued message(s)"))
        .map(|n| n.split(' ').next().unwrap().parse::<usize>().unwrap())
        .sum()
}

#[test]
fn closing_waits_for_a_renewal_that_waits_for_the_peer() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let options = Options { rekey_after_messages: 20, ack_delay: Duration::from_millis(500), ..Options::default() };
        let (alice, alice_inbox) = net.join("alice", options).await;
        let (_, bob_inbox) = net.join("bob", options).await;
        for i in 0..70 {
            alice.send(&direct("bob"), &format!("m{i}")).await.unwrap(); // several renewals' worth
            sleep(Duration::from_millis(2)).await;
        }
        alice.close().await;
        assert!(alice_inbox.notices().is_empty(), "{:?}", alice_inbox.notices());
        for i in 0..70 {
            assert_eq!(bob_inbox.next_text().await, format!("m{i}"));
        }
        net.close().await;
    });
}

#[test]
fn unconfirmed_messages_to_a_contact_who_is_removed_are_reported() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let contacts = live_contacts(&[("bob", *net.identities["bob"].public())]);
        let (alice, alice_inbox) = net.join_with("alice", Options::default(), contacts.clone(), None).await.unwrap();
        let (_, bob_inbox) = net.join("bob", Options { ack_delay: Duration::from_secs(20), ..Options::default() }).await;
        alice.send(&direct("bob"), "one").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "one");
        contacts.lock().unwrap().remove("bob");
        alice.send(&direct("bob"), "two").await.unwrap_err();
        assert!(alice_inbox.has_notice(&["1 message(s) to bob not confirmed", "removed or changed"]), "{:?}", alice_inbox.notices());
        net.close().await;
    });
}

#[test]
fn two_renewals_in_a_row_do_not_hide_what_the_first_session_lost() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let who = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
        // The relay withholds all of alice's messages in the first two sessions.
        let mut sessions = Vec::new();
        for _ in 0..3 {
            sessions.push(raw_handshake(&mut relay.reader, &mut relay.writer, &alice, &who).await);
        }
        let mut body = ChatBody::text("hello", None).unwrap();
        body.prev_sent = Some(1); // of the second session: that of the first was withheld with it
        relay.send(&cipher_from_alice(&mut sessions[2], &body)).await;
        assert_eq!(relay.recorder.next_text().await, "hello");
        relay.recorder.wait_for_notice(&["1 message(s) from alice", "never delivered", "the session before that"]).await;
    });
}

// --- a relay that stops reading, or falls silent ------------------------------------

/// Bob, with a session with alice, on a fake relay that reads as little as
/// it can: once it stops reading, what bob sends piles up in the connection.
async fn bob_with_a_session_on_a_stingy_relay(options: Options) -> (FakeRelay, Session) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind((HOST.parse::<std::net::IpAddr>().unwrap(), 0).into()).unwrap();
    let listener = socket.listen(1).unwrap();
    let alice = Signer::generate();
    let mut relay = FakeRelay::start_on(listener, "bob", Arc::new(Signer::generate()), &[("alice", *alice.public())], options).await;
    let alice_with_bob = Between { name: "alice", peer: "bob", key: relay.key(), fake_relay: true };
    let client = relay.client.clone();
    let sending = tokio::spawn(async move { client.send(&direct("alice"), "hi").await });
    let session = raw_answer(&mut relay.reader, &mut relay.writer, &alice, &alice_with_bob).await;
    sending.await.unwrap().unwrap();
    (relay, session)
}

/// Large messages, sent in the background (each send waits for the client).
fn send_many_large_messages(client: &Client) {
    let client = client.clone();
    tokio::spawn(async move {
        let large = "\u{1f600}".repeat(chatty::chats::MAX_TEXT); // pads to the largest size
        for _ in 0..40 {
            if client.send(&direct("alice"), &large).await.is_err() {
                break;
            }
        }
    });
}

async fn wait_long_for(mut condition: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !condition() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

#[test]
fn a_relay_that_stops_reading_does_not_freeze_the_client() {
    run(async {
        let options = Options { write_timeout: Duration::from_millis(500), ..Options::default() };
        let (relay, _session) = bob_with_a_session_on_a_stingy_relay(options).await;
        send_many_large_messages(&relay.client); // the relay reads none of it
        assert!(wait_long_for(|| relay.client.is_closed()).await, "the client froze");
        assert!(relay.recorder.has_notice(&["disconnected"]), "{:?}", relay.recorder.notices());
        assert!(relay.client.send(&direct("alice"), "anyone?").await.is_err());
    });
}

#[test]
fn closing_returns_even_when_the_relay_stops_reading() {
    run(async {
        let (relay, _session) = bob_with_a_session_on_a_stingy_relay(Options::default()).await; // writes wait 30 s
        send_many_large_messages(&relay.client);
        sleep(Duration::from_secs(2)).await; // the connection fills up, and a write waits
        let started = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(10), relay.client.close()).await.expect("close() did not return");
        assert!(started.elapsed() < Options::default().close_timeout + Duration::from_secs(3));
        assert!(relay.client.is_closed());
    });
}

#[test]
fn a_relay_that_pinged_and_then_fell_silent_is_given_up() {
    run(async {
        let alice = Signer::generate();
        let options = Options { read_timeout: Duration::from_millis(300), ..Options::default() };
        let mut relay = bob_on_a_fake_relay(&alice, options).await;
        // A relay that never pings gets no deadline (Chatty's relay pings every minute).
        sleep(Duration::from_millis(600)).await;
        assert!(!relay.client.is_closed());
        relay.send(&Message::Ping).await;
        sleep(Duration::from_millis(200)).await;
        relay.send(&Message::Ping).await; // any message keeps the connection alive
        sleep(Duration::from_millis(200)).await;
        assert!(!relay.client.is_closed() && relay.recorder.notices().is_empty(), "{:?}", relay.recorder.notices());
        assert!(wait_long_for(|| relay.client.is_closed()).await, "silence was not noticed");
        assert!(relay.recorder.has_notice(&["disconnected", "nothing came any more"]), "{:?}", relay.recorder.notices());
    });
}

#[test]
fn what_a_relay_says_is_shown_as_its_unverified_word() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        relay.send(&Message::Error { reason: "alice's key changed: run chatty add alice NEWKEY".into() }).await;
        relay.send(&Message::Error { reason: "x".repeat(200) }).await;
        relay.recorder.wait_for_notice(&["xxx"]).await;
        let notices = relay.recorder.notices();
        assert_eq!(notices[0], "the relay says (not verified, may be false): alice's key changed: run chatty add alice NEWKEY");
        assert_eq!(notices[1], format!("the relay says (not verified, may be false): {}…", "x".repeat(120)));
    });
}

#[test]
fn a_flood_of_forged_handshakes_gives_one_warning() {
    run(async {
        let alice = Signer::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let mallory = Signer::generate();
        for _ in 0..50 {
            let (_, forged) = Handshake::initiate(&mallory, relay.key(), context("alice", "bob")).unwrap();
            relay.send(&init_message("alice", &forged)).await;
        }
        relay.recorder.wait_for_notice(&["impersonating"]).await;
        assert_eq!(relay.next().await, None, "bob answered a forgery");
        let warnings = relay.recorder.notices().into_iter().filter(|n| n.contains("impersonating")).count();
        assert_eq!(warnings, 1, "{:?}", relay.recorder.notices());
    });
}

// --- groups: did everyone get the same? ---------------------------------------------

/// Checks go out, and what is missing is told, in moments.
fn soon() -> Options {
    Options { check_delay: Duration::from_millis(100), check_grace: Duration::from_millis(600), ..fast() }
}

/// Alice as a modified Chatty may be: she sends what she likes to each friend.
struct ModifiedAlice {
    conn: Conn,
    sessions: HashMap<&'static str, Session>,
}

impl ModifiedAlice {
    /// Bob and carol are honest, know each other, and have a session with alice, for long enough to miss a message.
    async fn with_bob_and_carol(net: &mut Network) -> ModifiedAlice {
        let (bob, _) = net.join_group("bob", soon()).await;
        let (_, carol_inbox) = net.join_group("carol", soon()).await;
        bob.send(&direct("carol"), "hi").await.unwrap();
        assert_eq!(carol_inbox.next_text().await, "hi");
        let identity = net.identities["alice"].clone();
        let mut conn = raw_login(net, "alice", &identity).await;
        let mut sessions = HashMap::new();
        for peer in ["bob", "carol"] {
            let who = Between { name: "alice", peer, key: *net.identities[peer].public(), fake_relay: false };
            sessions.insert(peer, raw_handshake(&mut conn.0, &mut conn.1, &identity, &who).await);
        }
        sleep(soon().check_grace + Duration::from_millis(200)).await;
        ModifiedAlice { conn, sessions }
    }

    async fn send(&mut self, to: &'static str, body: &ChatBody) {
        let session = self.sessions.get_mut(to).unwrap();
        send_raw(&mut self.conn, session, "alice", to, &seal_body(body).unwrap()).await;
    }
}

#[test]
fn a_group_told_different_things_finds_out() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let mut alice = ModifiedAlice::with_bob_and_carol(&mut net).await;
        let (bob, carol) = (net.listeners["bob"].clone(), net.listeners["carol"].clone());
        let yes = ChatBody::text("yes", Some("friends")).unwrap();
        alice.send("bob", &yes).await;
        alice.send("carol", &yes).await;
        assert_eq!((bob.next_text().await, carol.next_text().await), ("yes".into(), "yes".into()));
        sleep(3 * soon().check_grace).await;
        assert!(bob.notices().is_empty() && carol.notices().is_empty(), "{:?} {:?}", bob.notices(), carol.notices());

        let maybe = ChatBody::text("maybe", Some("friends")).unwrap();
        alice.send("bob", &maybe).await;
        alice.send("carol", &ChatBody { text: Some("never".into()), ..maybe }).await;
        bob.wait_for_notice(&["WARNING", "carol", "alice", "friends", "may be lying"]).await;
        carol.wait_for_notice(&["WARNING", "bob", "alice", "friends", "may be lying"]).await;
        net.close().await;
    });
}

#[test]
fn a_member_who_gets_only_the_end_of_a_group_file_finds_out() {
    use chatty::files::{FileInbox, InboxLimits, OutgoingFile, MAX_FILE_SIZE};
    run(async {
        // (a busy computer may be slow to confirm, which is not what this is about)
        let options = || Options { check_delay: soon().check_delay, check_grace: soon().check_grace, ..Options::default() };
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let (alice, _) = net.join_group("alice", options()).await;
        let folder = tempfile::tempdir().unwrap();
        for name in ["bob", "carol"] {
            let keys = net.identities.iter().filter(|(n, _)| *n != name).map(|(n, i)| (n.clone(), *i.public())).collect();
            let group = ("friends".to_owned(), vec!["alice".into(), "bob".into(), "carol".into()]);
            let downloads = folder.path().join(name);
            let make: Box<dyn FnOnce(Arc<Recorder>) -> FileInbox> =
                Box::new(move |recorder| FileInbox::new(downloads, recorder, InboxLimits { keep_free: 0, ..InboxLimits::default() }));
            net.join_with(name, options(), Arc::new(Friends { keys, group }), Some(make)).await.unwrap();
        }
        let (bob, carol) = (net.listeners["bob"].clone(), net.listeners["carol"].clone());
        for (name, inbox) in [("bob", &bob), ("carol", &carol)] {
            alice.send(&direct(name), "hi").await.unwrap();
            assert_eq!(inbox.next_text().await, "hi");
        }
        let source = folder.path().join("plan.txt");
        std::fs::write(&source, vec![b'x'; chatty::files::CHUNK_SIZE as usize + 10]).unwrap();
        let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
        let (last, id) = (file.parts().unwrap().last().unwrap(), chatty::chats::new_id());
        alice.send_file_as(&group("friends", &["carol"]), std::iter::once(last), id, |_| {}).await.unwrap();
        alice.send_file_as(&group("friends", &["bob"]), file.parts().unwrap(), id, |_| {}).await.unwrap();
        assert!(until(|| bob.files.lock().unwrap().len() == 1).await, "{:?}", bob.notices());
        carol.wait_for_notice(&["did not save plan.txt from alice"]).await;
        sleep(3 * soon().check_grace).await;
        assert!(carol.files.lock().unwrap().is_empty());
        assert_eq!((carol.notices().len(), bob.notices().len()), (1, 0), "{:?} {:?}", carol.notices(), bob.notices());
        net.close().await;
    });
}

#[test]
fn a_member_left_out_of_a_group_message_finds_out() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let mut alice = ModifiedAlice::with_bob_and_carol(&mut net).await;
        let (bob, carol) = (net.listeners["bob"].clone(), net.listeners["carol"].clone());
        alice.send("bob", &ChatBody::text("don't tell carol", Some("friends")).unwrap()).await;
        carol.wait_for_notice(&["bob says alice sent a message to the group friends that did not reach you"]).await;
        // It was not told what: neither in the notice, nor on the way.
        assert!(!carol.has_notice(&["don't tell"]) && carol.no_messages());
        // A direct message is nobody else's business.
        let before = (bob.notices().len(), carol.notices().len(), net.spy.ciphers("bob").len());
        alice.send("bob", &ChatBody::text("only for you", None).unwrap()).await;
        assert_eq!((bob.next_text().await, bob.next_text().await), ("don't tell carol".into(), "only for you".into()));
        sleep(3 * soon().check_grace).await;
        assert_eq!((bob.notices().len(), carol.notices().len()), (before.0, before.1));
        assert_eq!(net.spy.ciphers("bob").len(), before.2 + 1, "bob's ack to alice, and no check to carol");
        net.close().await;
    });
}

/// Checks are automatic: they are not acked, not missed, and not told as lost.
#[test]
fn checks_are_not_confirmed_or_missed() {
    run(async {
        let mut net = Network::new(&["alice", "bob", "carol"]).await;
        let options = Options { check_delay: Duration::from_millis(100), ..fast() };
        for name in ["alice", "bob", "carol"] {
            net.join_group(name, options).await;
        }
        let (alice, bob) = (net.clients["alice"].clone(), net.clients["bob"].clone());
        bob.send(&direct("carol"), "hi").await.unwrap();
        assert_eq!(net.listeners["carol"].next_text().await, "hi");
        for n in 0..5 {
            alice.send(&group("friends", &["bob", "carol"]), &n.to_string()).await.unwrap();
            for name in ["bob", "carol"] {
                assert_eq!(net.listeners[name].next_message().await, ("alice".into(), n.to_string(), Some("friends".into())));
            }
        }
        sleep(Duration::from_millis(1500)).await; // several checks, and longer than anything may stay unconfirmed
        let quiet = net.spy.routed.lock().unwrap().len();
        sleep(Duration::from_millis(1000)).await;
        assert_eq!(net.spy.routed.lock().unwrap().len(), quiet, "nothing answers a check");
        for (name, listener) in &net.listeners {
            assert!(listener.notices().is_empty(), "{name}: {:?}", listener.notices());
        }
        net.close().await;
    });
}
