//! End-to-end tests: a real relay server and several clients over localhost.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chatty::chats::{pad, ChatBody, PADDED_SIZES};
use chatty::client::{Client, LoginFailure, Options, Security, Target};
use chatty::crypto::{Handshake, HandshakeOffer, Identity, PublicIdentity, Session, TAG_SIZE};
use chatty::protocol::{auth_payload, FrameReader, FrameWriter, Message, PROTOCOL_VERSION};
use chatty::server::Limits;
use common::*;
use tokio::net::TcpStream;
use tokio::time::sleep;

type Conn = (FrameReader<tokio::net::tcp::OwnedReadHalf>, FrameWriter<tokio::net::tcp::OwnedWriteHalf>);

/// Log in without the client, to act like a modified (malicious) client.
async fn raw_login(net: &Network, username: &str, identity: &Identity) -> Conn {
    let (read, write) = TcpStream::connect((HOST, net.server.port())).await.unwrap().into_split();
    let (mut reader, mut writer) = (FrameReader::new(read, Some(TIMEOUT)), FrameWriter::new(write));
    writer
        .send(&Message::Hello { username: username.into(), identity: *identity.public().raw(), version: PROTOCOL_VERSION })
        .await
        .unwrap();
    let Message::Challenge { nonce, .. } = reader.receive().await.unwrap() else { panic!("no challenge") };
    writer.send(&Message::Auth { signature: identity.sign(&auth_payload(&nonce, username, HOST)) }).await.unwrap();
    assert_eq!(reader.receive().await.unwrap(), Message::Welcome);
    (reader, writer)
}

/// Log in as `name` and complete a handshake with `peer`, to send hand-made messages.
async fn raw_session(net: &Network, name: &str, peer: &str) -> (Conn, Session) {
    let identity = net.identities[name].clone();
    let (mut reader, mut writer) = raw_login(net, name, &identity).await;
    let mut handshake = Handshake::new(&identity, *net.identities[peer].public(), false).unwrap();
    let offer = handshake.offer(&identity).unwrap();
    writer.send(&Message::Offer { peer: peer.into(), ephemeral: offer.ephemeral, signature: offer.signature, reply: false }).await.unwrap();
    let Message::Offer { ephemeral, signature, reply, .. } = reader.receive().await.unwrap() else { panic!("no answer") };
    assert!(reply);
    let session = handshake.complete(&HandshakeOffer { ephemeral, signature, reply }).unwrap();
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
            seen.lock().unwrap().push(hello);
            writer.send(&Message::Challenge { nonce: [1; 32], server: "victim.example.org".into() }).await.unwrap();
            loop {
                let Ok(message) = reader.receive().await else { break };
                seen.lock().unwrap().push(message);
            }
        });
        let target = Target::new(HOST, port, Security::Plain);
        let contacts = live_contacts(&[]);
        let error = Client::connect(
            "alice",
            Arc::new(Identity::generate()),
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

#[test]
fn an_impostor_cannot_complete_the_handshake() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        // Mallory grabbed the username "bob" on the relay before the real Bob,
        // and runs a modified client that answers handshakes with her own key.
        let mallory = Identity::generate();
        let (mut reader, mut writer) = raw_login(&net, "bob", &mallory).await;
        let (alice, alice_inbox) = net.join("alice", Options::default()).await;
        alice.send(&direct("bob"), "my secret").await.unwrap();
        let Message::Offer { peer, ephemeral: answered, .. } = reader.receive().await.unwrap() else { panic!() };
        assert_eq!(peer, "alice");
        let alice_key = *net.identities["alice"].public();
        let fake = Handshake::new(&mallory, alice_key, false).unwrap();
        let ephemeral = fake.offer(&mallory).unwrap().ephemeral;
        let signature = mallory.sign(&Handshake::signed_payload(&ephemeral, mallory.public(), &alice_key, true, &answered));
        writer.send(&Message::Offer { peer: "alice".into(), ephemeral, signature, reply: true }).await.unwrap();
        alice_inbox.wait_for_notice(&["WARNING", "bob"]).await;
        reader.read_timeout = Some(Duration::from_millis(200));
        assert!(reader.receive().await.is_err()); // Alice sent nothing more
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
        let wrong_bob = Arc::new(Identity::generate());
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
fn a_replayed_handshake_offer_is_refused() {
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let (alice, _) = net.join("alice", Options::default()).await;
        let (_, bob_inbox) = net.join("bob", Options::default()).await;
        alice.send(&direct("bob"), "hello").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "hello");
        let routed = |sender: &str| -> Vec<Message> {
            let routed = net.spy.routed.lock().unwrap();
            routed.iter().filter(|(s, m)| s == sender && matches!(m, Message::Offer { .. })).map(|(_, m)| m.clone()).collect()
        };
        let first = routed("alice").into_iter().next().expect("alice's offer");
        assert!(matches!(first, Message::Offer { reply: false, .. }));
        let answered = routed("bob").len();
        // The relay sends Alice's old offer to Bob again.
        net.server.inject("alice", &first);
        bob_inbox.wait_for_notice(&["already used", "alice"]).await;
        sleep(Duration::from_millis(100)).await;
        assert_eq!(routed("bob").len(), answered, "Bob answered a replayed offer");
        alice.send(&direct("bob"), "still the same session").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "still the same session");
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
        assert!(bob_inbox.has_notice(&["1 message", "missing"]));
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
        let mut target = Target::new(HOST, port, Security::Pinned([0; 32]));
        target.timeout = Duration::from_millis(200);
        let error = Client::connect(
            "alice",
            Arc::new(Identity::generate()),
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
        let target = Target::new(HOST, net.server.port(), Security::Pinned([0; 32]));
        let error = Client::connect(
            "alice",
            Arc::new(Identity::generate()),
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
    // A relay of Chatty 0.2 refuses a hello with a version by closing the connection.
    run(async {
        let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = FrameReader::new(stream, None);
            let _ = reader.receive().await; // the hello, then hang up
        });
        let target = Target::new(HOST, port, Security::Plain);
        let error = Client::connect(
            "alice",
            Arc::new(Identity::generate()),
            live_contacts(&[]),
            Arc::new(Recorder::default()),
            None,
            Options::default(),
            &target,
        )
        .await
        .err()
        .unwrap();
        assert!(error.message.contains("ask its host to upgrade"), "{error}");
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
        contacts.lock().unwrap().insert("bob".into(), *Identity::generate().public());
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
                contacts.lock().unwrap().insert("bob".into(), *Identity::generate().public());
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

fn offers_from(net: &Network, sender: &str) -> usize {
    net.spy.routed.lock().unwrap().iter().filter(|(s, m)| s == sender && matches!(m, Message::Offer { .. })).count()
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
        assert!(until(|| offers_from(&net, "alice") == 2).await); // the first handshake, then the re-key
        assert!(until(|| offers_from(&net, "bob") == 2).await);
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
        assert_eq!(offers_from(&net, "alice"), 1); // only a session in use is re-keyed
        alice.send(&direct("bob"), "later").await.unwrap();
        assert!(until(|| offers_from(&net, "bob") == 2).await);
        alice.send(&direct("bob"), "fresh keys").await.unwrap();
        assert_eq!(bob_inbox.next_text().await, "later");
        assert_eq!(bob_inbox.next_text().await, "fresh keys");
        assert!(alice_inbox.notices().is_empty() && bob_inbox.notices().is_empty());
        net.close().await;
    });
}

const UNLIMITED: Limits = Limits {
    rate: 1000.0,
    burst: 1000,
    max_connections: 100,
    max_per_ip: 10,
    max_users: 1000,
    login_timeout: Duration::from_secs(10),
    idle_timeout: Duration::from_secs(600),
    max_queue_bytes: 1 << 20,
    max_total_queue_bytes: 1 << 30,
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
fn the_old_session_is_not_accepted_after_a_rekey_we_started() {
    // Someone holding the old session's keys who injects a message through
    // the relay after the re-key is refused at once, not only after the grace period.
    run(async {
        let mut net = Network::new(&["alice", "bob"]).await;
        let slow = Options { ack_delay: Duration::from_secs(2), confirm_timeout: Duration::from_secs(5), ..Options::default() };
        // A raw "alice", so the test holds her session keys (as a thief with a memory snapshot would).
        let (mut conn, mut stolen) = {
            let (bob, bob_inbox) =
                net.join("bob", Options { rekey_after_messages: 1, old_session_grace: Duration::from_secs(30), ..slow }).await;
            let (mut conn, mut session) = raw_session(&net, "alice", "bob").await;
            send_raw(&mut conn, &mut session, "alice", "bob", &pad(&text_body("hello")).unwrap()).await;
            assert_eq!(bob_inbox.next_text().await, "hello");
            bob.send(&direct("alice"), "hi").await.unwrap(); // bob's first message: he re-keys
                                                             // Answer bob's re-key, as the real alice would.
            let identity = net.identities["alice"].clone();
            loop {
                match conn.0.receive().await.unwrap() {
                    Message::Offer { ephemeral, signature, reply: false, .. } => {
                        let mut answer = Handshake::new(&identity, *net.identities["bob"].public(), true).unwrap();
                        answer.complete(&HandshakeOffer { ephemeral, signature, reply: false }).unwrap();
                        let offer = answer.offer(&identity).unwrap();
                        conn.1
                            .send(&Message::Offer {
                                peer: "bob".into(),
                                ephemeral: offer.ephemeral,
                                signature: offer.signature,
                                reply: true,
                            })
                            .await
                            .unwrap();
                        break;
                    }
                    _ => continue,
                }
            }
            (conn, session)
        };
        let bob_inbox = net.listeners["bob"].clone();
        sleep(Duration::from_millis(100)).await;
        send_raw(&mut conn, &mut stolen, "alice", "bob", &pad(&text_body("forged")).unwrap()).await;
        bob_inbox.wait_for_notice(&["could not decrypt", "alice"]).await;
        assert!(bob_inbox.no_messages());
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
        sleep(2 * fast().confirm_timeout).await;
        assert!(alice_inbox.notices().is_empty(), "{:?}", alice_inbox.notices());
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
        let (alice, _) = net.join("alice", Options { file_rate: 200.0, ..fast() }).await;
        let contacts = net.everyone_but("bob");
        let make: Box<dyn FnOnce(Arc<Recorder>) -> FileInbox> =
            Box::new(move |recorder| FileInbox::new(downloads, recorder, InboxLimits { keep_free: 0, ..InboxLimits::default() }));
        let (_, bob_inbox) = net.join_with("bob", fast(), contacts, Some(make)).await.unwrap();
        // More parts than the window: the last ones wait for confirmations.
        let size = 4 * chatty::files::CHUNK_SIZE + 1000;
        let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        let source = folder.path().join("holiday.jpg");
        std::fs::write(&source, &data).unwrap();
        let file = OutgoingFile::open(&source, MAX_FILE_SIZE).unwrap();
        let mut progress = 0;
        alice.send_file(&direct("bob"), file.parts().unwrap(), |_| progress += 1).await.unwrap();
        assert_eq!(progress, 5);
        assert!(until(|| !bob_inbox.files.lock().unwrap().is_empty()).await, "{:?}", bob_inbox.notices());
        let (sender, name, size, path, group) = bob_inbox.files.lock().unwrap()[0].clone();
        assert_eq!((sender.as_str(), name.as_str(), size, group), ("alice", "holiday.jpg", size, None));
        assert_eq!(std::fs::read(path).unwrap(), data);
        net.close().await;
    });
}

// --- a relay that claims a peer went offline -------------------------------------

fn offer_from_alice(offer: &HandshakeOffer) -> Message {
    Message::Offer { peer: "alice".into(), ephemeral: offer.ephemeral, signature: offer.signature, reply: offer.reply }
}

fn cipher_from_alice(session: &mut Session, body: &ChatBody) -> Message {
    let (counter, ciphertext) = session.encrypt(&pad(&body.encode().unwrap()).unwrap(), &ad("alice", "bob")).unwrap();
    Message::Cipher { peer: "alice".into(), counter, ciphertext }
}

async fn bob_on_a_fake_relay(alice: &Identity, options: Options) -> FakeRelay {
    FakeRelay::start("bob", Arc::new(Identity::generate()), &[("alice", *alice.public())], options).await
}

#[test]
fn a_forged_undeliverable_does_not_reenable_handshake_replay() {
    run(async {
        let alice = Identity::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let bob_key = relay.key();
        let offer = Handshake::new(&alice, bob_key, false).unwrap().offer(&alice).unwrap();
        relay.send(&offer_from_alice(&offer)).await;
        assert!(matches!(relay.next().await, Some(Message::Offer { reply: true, .. })), "bob answers");
        // The relay claims alice went offline, then replays the same old offer.
        relay.send(&Message::Undeliverable { peer: "alice".into() }).await;
        relay.send(&offer_from_alice(&offer)).await;
        assert_eq!(relay.next().await, None, "bob answered a replayed handshake");
    });
}

/// What bob is told when alice re-keys after the relay withheld her third
/// message, with or without a forged "alice went offline" in between.
fn notices_after_a_withheld_tail(forge: bool) -> Vec<String> {
    let mut notices = vec![];
    run(async {
        let alice = Identity::generate();
        let mut relay = bob_on_a_fake_relay(&alice, Options::default()).await;
        let bob_key = relay.key();
        let mut first = Handshake::new(&alice, bob_key, false).unwrap();
        relay.send(&offer_from_alice(&first.offer(&alice).unwrap())).await;
        let Some(Message::Offer { ephemeral, signature, reply: true, .. }) = relay.next().await else { panic!("no reply") };
        let mut session = first.complete(&HandshakeOffer { ephemeral, signature, reply: true }).unwrap();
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
        let mut second = Handshake::new(&alice, bob_key, false).unwrap();
        relay.send(&offer_from_alice(&second.offer(&alice).unwrap())).await;
        let reply = loop {
            match relay.next().await {
                Some(Message::Offer { ephemeral, signature, reply: true, .. }) => {
                    break HandshakeOffer { ephemeral, signature, reply: true }
                }
                Some(_) => continue,
                None => panic!("no reply"),
            }
        };
        let mut session = second.complete(&reply).unwrap();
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
