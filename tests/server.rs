// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The relay server, driven by hand-made (sometimes malicious) clients.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::collections::HashMap;

use chatty::client::Contacts;
use chatty::crypto::{Identity, PublicIdentity, Stage};
use chatty::logging::{Level, Log};
use chatty::protocol::{auth_payload, FrameReader, FrameWriter, Message, MAX_FRAME, PROTOCOL_VERSION};
use chatty::server::{Limits, RelayConfig, RelayServer};
use common::{run, HOST};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::sleep;

struct Conn {
    reader: FrameReader<OwnedReadHalf>,
    writer: FrameWriter<OwnedWriteHalf>,
}

impl Conn {
    async fn send(&mut self, message: &Message) {
        self.writer.send(message).await.unwrap();
    }

    async fn receive(&mut self) -> Message {
        self.reader.receive().await.unwrap()
    }

    /// The server must close the connection (possibly after sending an Error).
    async fn assert_closed(mut self) {
        loop {
            if self.reader.receive().await.is_err() {
                return;
            }
        }
    }
}

struct Relay {
    server: RelayServer,
    log: Arc<Mutex<Vec<(Level, String)>>>,
    refused: Arc<Mutex<Vec<(String, PublicIdentity)>>>,
}

impl Drop for Relay {
    /// In every test, whatever happens in it: the log names no user and no network.
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        for (_, text) in self.log.lock().unwrap().iter() {
            let named = ["alice", "bob", "carol", "dave", "mallory", "oldie", "127.0.0"].iter().find(|name| text.contains(*name));
            assert_eq!(named, None, "{text}");
        }
    }
}

async fn running(limits: Limits, members: Option<Vec<(&str, PublicIdentity)>>) -> Relay {
    let members = members.map(|members| {
        let members: HashMap<String, PublicIdentity> = members.into_iter().map(|(n, k)| (n.to_owned(), k)).collect();
        Arc::new(members) as Arc<dyn Contacts>
    });
    running_with(limits, members).await
}

async fn running_with(limits: Limits, members: Option<Arc<dyn Contacts>>) -> Relay {
    let log = Arc::new(Mutex::new(Vec::new()));
    let records = log.clone();
    let logger: Log = Arc::new(move |level, text: &str| records.lock().unwrap().push((level, text.to_owned())));
    let mut config = RelayConfig::new(HOST, None, logger);
    config.limits = limits;
    let refused = Arc::new(Mutex::new(Vec::new()));
    if members.is_some() {
        let turned_away = refused.clone();
        config.on_refused = Some(Arc::new(move |name: &str, key| turned_away.lock().unwrap().push((name.to_owned(), key))));
    }
    config.members = members;
    Relay { server: RelayServer::start(config, HOST, 0).await.unwrap(), log, refused }
}

async fn connect(relay: &Relay) -> Conn {
    let (read, write) = TcpStream::connect((HOST, relay.server.port())).await.unwrap().into_split();
    Conn { reader: FrameReader::new(read, Some(Duration::from_secs(2))), writer: FrameWriter::new(write) }
}

async fn login_signed(relay: &Relay, username: &str, identity: &Identity, signer: &Identity, server: &str) -> (Conn, Message) {
    let mut conn = connect(relay).await;
    conn.send(&Message::Hello { username: username.into(), identity: *identity.public().raw(), version: PROTOCOL_VERSION }).await;
    let Message::Challenge { nonce, server: name } = conn.receive().await else { panic!("no challenge") };
    assert_eq!(name, HOST); // as an honest client checks
    conn.send(&Message::Auth { signature: signer.sign(&auth_payload(&nonce, username, server)) }).await;
    let reply = conn.receive().await;
    (conn, reply)
}

async fn login(relay: &Relay, username: &str, identity: &Identity) -> (Conn, Message) {
    login_signed(relay, username, identity, identity, HOST).await
}

fn cipher(to: &str) -> Message {
    Message::Cipher { peer: to.into(), counter: 0, ciphertext: vec![0x99; 32] }
}

fn is_error(message: &Message) -> bool {
    matches!(message, Message::Error { .. })
}

// --- login ---------------------------------------------------------------------------

/// At every level: what `--verbose` shows, too.
#[test]
fn the_log_names_no_user_and_no_network() {
    run(async {
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let limits = Limits { login_burst: 1, login_rate: 0.001, connect_burst: 5, connect_rate: 0.001, ..Limits::default() };
        let relay = running(limits, Some(vec![("alice", *alice.public())])).await;
        let (_online, welcome) = login(&relay, "alice", &alice).await;
        assert_eq!(welcome, Message::Welcome);
        assert!(is_error(&login(&relay, "alice", &alice).await.1)); // too often
        assert!(is_error(&login(&relay, "mallory", &mallory).await.1)); // not a member
        let mut old = connect(&relay).await;
        old.send(&Message::Hello { username: "oldie".into(), identity: *alice.public().raw(), version: 1 }).await;
        old.assert_closed().await;
        for _ in 0..3 {
            connect(&relay).await.assert_closed().await; // its network connects too often, in the end
        }
        let log = relay.log.lock().unwrap().clone();
        for happened in ["online", "too often", "not a member", "older than this relay", "refusing a connection"] {
            assert!(log.iter().any(|(_, text)| text.contains(happened)), "{happened}: {log:?}");
        }
        // That none of it names anyone is checked as the relay is dropped, here as in every test.
    });
}

#[test]
fn login_succeeds_and_wrong_signatures_are_rejected() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let (_conn, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);

        let (conn, reply) = login_signed(&relay, "bob", &alice, &mallory, HOST).await;
        assert_eq!(reply, Message::Error { reason: "authentication failed".into() });
        conn.assert_closed().await;

        // A signature made for another username, or for another relay, is worthless here.
        let (conn, reply) = {
            let mut conn = connect(&relay).await;
            conn.send(&Message::Hello { username: "carol".into(), identity: *mallory.public().raw(), version: PROTOCOL_VERSION }).await;
            let Message::Challenge { nonce, .. } = conn.receive().await else { panic!() };
            conn.send(&Message::Auth { signature: mallory.sign(&auth_payload(&nonce, "dave", HOST)) }).await;
            let reply = conn.receive().await;
            (conn, reply)
        };
        assert!(is_error(&reply));
        conn.assert_closed().await;
        let (conn, reply) = login_signed(&relay, "erin", &mallory, &mallory, "other.example.org").await;
        assert!(is_error(&reply));
        conn.assert_closed().await;
    });
}

#[test]
fn a_connection_must_start_with_hello() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let mut conn = connect(&relay).await;
        conn.send(&Message::Ping).await;
        assert_eq!(conn.receive().await, Message::Error { reason: "expected hello".into() });
        conn.assert_closed().await;
    });
}

#[test]
fn another_protocol_version_is_told_who_should_upgrade() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let identity = Identity::generate();
        for (version, words) in [(2, "your Chatty is older"), (PROTOCOL_VERSION + 1, "ask its host to upgrade")] {
            let mut conn = connect(&relay).await;
            conn.send(&Message::Hello { username: "alice".into(), identity: *identity.public().raw(), version }).await;
            let Message::Error { reason } = conn.receive().await else { panic!("no error") };
            assert!(reason.contains(words), "{reason}");
            conn.assert_closed().await;
        }
        assert!(!relay.server.is_online("alice"));
    });
}

#[test]
fn the_allowlist_rejects_strangers_and_wrong_keys_and_tells_the_operator() {
    run(async {
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let relay = running(Limits::default(), Some(vec![("alice", *alice.public())])).await;
        let (_ok, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);
        for name in ["mallory", "alice"] {
            let (conn, reply) = login(&relay, name, &mallory).await;
            assert_eq!(reply, Message::Error { reason: "not a member of this relay: ask the relay's host to add you".into() });
            conn.assert_closed().await;
        }
        let refused = relay.refused.lock().unwrap().clone();
        assert_eq!(refused, vec![("mallory".to_string(), *mallory.public()), ("alice".to_string(), *mallory.public())]);
        assert!(relay.log.lock().unwrap().iter().any(|(_, t)| t == "login refused: not a member of this relay"));
    });
}

#[test]
fn without_an_allowlist_a_username_is_bound_to_its_first_key() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let (first, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);
        drop(first);
        let (impostor, reply) = login(&relay, "alice", &mallory).await;
        assert_eq!(reply, Message::Error { reason: "username is taken by another key".into() });
        impostor.assert_closed().await;
    });
}

#[test]
fn a_silent_connection_is_closed_after_the_login_timeout() {
    run(async {
        let relay = running(Limits { login_timeout: Duration::from_millis(100), ..Limits::default() }, None).await;
        connect(&relay).await.assert_closed().await; // never sent Hello
    });
}

#[test]
fn logged_in_clients_are_capped_and_a_reconnect_takes_no_new_place() {
    run(async {
        let relay = running(Limits { max_connections: 1, ..Limits::default() }, None).await;
        let alice = Identity::generate();
        let (_alice, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);
        let (bob, reply) = login(&relay, "bob", &Identity::generate()).await;
        assert_eq!(reply, Message::Error { reason: "relay is full".into() });
        bob.assert_closed().await;
        let (_again, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);
    });
}

#[test]
fn pings_keep_an_idle_connection_alive_and_silence_ends_it() {
    run(async {
        let relay = running(Limits { idle_timeout: Duration::from_millis(200), ..Limits::default() }, None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        for _ in 0..4 {
            sleep(Duration::from_millis(100)).await;
            alice.send(&Message::Ping).await;
        }
        let (mut bob, _) = login(&relay, "bob", &Identity::generate()).await;
        bob.send(&cipher("alice")).await;
        assert_eq!(alice.receive().await.routed_peer(), Some("bob")); // still connected
        drop(bob);
        alice.assert_closed().await; // then silent for longer than the idle timeout
    });
}

// --- routing -------------------------------------------------------------------------

#[test]
fn messages_are_routed_with_the_authenticated_sender() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        let (mut bob, _) = login(&relay, "bob", &Identity::generate()).await;
        let offer = Message::Offer { peer: "bob".into(), stage: Stage::Init, ephemeral: [1; 32], answers: None, signature: [2; 64] };
        alice.send(&offer).await;
        alice.send(&cipher("bob")).await;
        assert_eq!(bob.receive().await, offer.with_peer("alice").unwrap());
        assert_eq!(bob.receive().await, cipher("alice"));
    });
}

#[test]
fn an_offline_recipient_is_reported_undeliverable() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        alice.send(&cipher("bob")).await;
        assert_eq!(alice.receive().await, Message::Undeliverable { peer: "bob".into() });
    });
}

#[test]
fn sending_to_yourself_is_refused() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        alice.send(&cipher("alice")).await;
        assert_eq!(alice.receive().await, Message::Error { reason: "you cannot message yourself".into() });
    });
}

#[test]
fn clients_may_send_only_routed_messages_and_pings_after_login() {
    run(async {
        let relay = running(Limits::default(), None).await;
        for (name, message) in [("alice", Message::Welcome), ("bob", Message::Undeliverable { peer: "carol".into() })] {
            let (mut conn, _) = login(&relay, name, &Identity::generate()).await;
            conn.send(&message).await;
            conn.assert_closed().await;
        }
    });
}

#[test]
fn a_reconnect_replaces_the_old_connection_and_going_away_takes_you_offline() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let alice = Identity::generate();
        let (old, _) = login(&relay, "alice", &alice).await;
        let (mut new, _) = login(&relay, "alice", &alice).await;
        old.assert_closed().await;
        let (mut bob, _) = login(&relay, "bob", &Identity::generate()).await;
        bob.send(&cipher("alice")).await;
        assert_eq!(new.receive().await, cipher("bob"));
        assert!(relay.server.is_online("alice"));
        drop(new);
        assert!(common::until(|| !relay.server.is_online("alice")).await);
        bob.send(&cipher("alice")).await;
        assert_eq!(bob.receive().await, Message::Undeliverable { peer: "alice".into() });
    });
}

#[test]
fn an_oversized_frame_or_garbage_disconnects_and_the_server_survives() {
    run(async {
        let relay = running(Limits::default(), None).await;
        let mut raw = TcpStream::connect((HOST, relay.server.port())).await.unwrap();
        raw.write_all(&((MAX_FRAME + 1) as u32).to_be_bytes()).await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), raw.read_to_end(&mut rest)).await.unwrap().unwrap();
        assert!(rest.is_empty()); // closed by the server

        let mut raw = TcpStream::connect((HOST, relay.server.port())).await.unwrap();
        raw.write_all(b"\x00\x00\x00\x07garbage").await.unwrap();
        drop(raw);
        let (_alice, reply) = login(&relay, "alice", &Identity::generate()).await;
        assert_eq!(reply, Message::Welcome);
    });
}

#[test]
fn flooding_is_rate_limited() {
    run(async {
        let relay = running(Limits { rate: 5.0, burst: 5, ..Limits::default() }, None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        let (_bob, _) = login(&relay, "bob", &Identity::generate()).await;
        for _ in 0..20 {
            if alice.writer.send(&cipher("bob")).await.is_err() {
                break;
            }
        }
        let mut told = false;
        while let Ok(message) = alice.reader.receive().await {
            told |= message == Message::Error { reason: "rate limit exceeded".into() };
        }
        assert!(told);
    });
}

#[test]
fn stopping_the_relay_closes_every_connection() {
    run(async {
        let mut relay = running(Limits::default(), None).await;
        let (alice, _) = login(&relay, "alice", &Identity::generate()).await;
        let idle = connect(&relay).await;
        relay.server.stop().await;
        alice.assert_closed().await;
        idle.assert_closed().await;
        assert!(TcpStream::connect((HOST, relay.server.port())).await.is_err());
    });
}

#[test]
fn strangers_get_small_frames_and_one_deadline_before_login() {
    run(async {
        let limits = Limits { login_timeout: Duration::from_millis(600), ..Limits::default() };
        let relay = running(limits, None).await;
        // A frame bigger than any login message is refused before it is read
        // (or parsed): a stranger cannot make the relay parse 64 KiB.
        let mut conn = connect(&relay).await;
        let mut big = String::from("{\"type\":\"hello\"");
        while big.len() < 5000 {
            big.push_str(&format!(",\"{}\":0", big.len()));
        }
        big.push('}');
        let mut frame = (big.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(big.as_bytes());
        conn.writer.send_frame(&frame).await.unwrap();
        conn.assert_closed().await;

        // The whole login has one deadline: answering each step just in time is not enough.
        let mut slow = connect(&relay).await;
        let identity = Identity::generate();
        sleep(Duration::from_millis(400)).await;
        slow.send(&Message::Hello { username: "slow".into(), identity: *identity.public().raw(), version: PROTOCOL_VERSION }).await;
        let Message::Challenge { nonce, .. } = slow.receive().await else { panic!("no challenge") };
        sleep(Duration::from_millis(400)).await; // each step under 600 ms, together over it
        let _ = slow.writer.send(&Message::Auth { signature: identity.sign(&auth_payload(&nonce, "slow", HOST)) }).await;
        assert!(!matches!(slow.reader.receive().await, Ok(Message::Welcome)));

        // After login, full-size frames are fine.
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (mut a, _) = login(&relay, "alice", &alice).await;
        let (mut b, _) = login(&relay, "bob", &bob).await;
        let large = Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![7; MAX_FRAME / 2] };
        a.send(&large).await;
        assert!(matches!(b.receive().await, Message::Cipher { ciphertext, .. } if ciphertext.len() == MAX_FRAME / 2));
    });
}

// --- TLS -----------------------------------------------------------------------------

/// A relay with its own self-signed certificate, as `chatty serve` makes it.
struct TlsRelay {
    relay: Relay,
    pin: [u8; 32],
    _dir: tempfile::TempDir,
}

async fn running_tls(limits: Limits) -> TlsRelay {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = chatty::tls::ensure_certificate(&dir.path().join("relay"), HOST).unwrap();
    let mut config = RelayConfig::new(HOST, Some(chatty::tls::server_config(&cert, &key).unwrap()), chatty::logging::silent());
    config.limits = limits;
    let pin = chatty::tls::certificate_fingerprint(&cert).unwrap();
    let relay = Relay { server: RelayServer::start(config, HOST, 0).await.unwrap(), log: Default::default(), refused: Default::default() };
    TlsRelay { relay, pin, _dir: dir }
}

type TlsConn = (FrameReader<tokio::io::ReadHalf<TlsStream>>, FrameWriter<tokio::io::WriteHalf<TlsStream>>);
type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

/// The TLS handshake (pinned, as clients do) on a connection already open.
async fn tls_handshake(relay: &TlsRelay, tcp: TcpStream) -> std::io::Result<TlsConn> {
    let config = chatty::tls::pinned_config(relay.pin, Default::default());
    let stream = tokio_rustls::TlsConnector::from(config).connect(chatty::tls::server_name(HOST)?, tcp).await?;
    let (read, write) = tokio::io::split(stream);
    Ok((FrameReader::new(read, Some(Duration::from_secs(2))), FrameWriter::new(write)))
}

/// A TLS 1.2 ClientHello, made by hand (this build of rustls speaks only 1.3).
fn tls12_client_hello() -> Vec<u8> {
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17]); // groups: P-256
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // point formats
    extensions.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03]); // ECDSA P-256 SHA-256
    let mut body = vec![0x03, 0x03]; // TLS 1.2, and no supported_versions extension
    body.extend_from_slice(&[7; 32]); // random
    body.push(0); // no session id
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]); // ECDHE AES-128-GCM suites
    body.extend_from_slice(&[0x01, 0x00]); // no compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut handshake = vec![0x01, 0x00];
    handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn the_relay_speaks_tls_1_3_and_refuses_1_2() {
    run(async {
        let relay = running_tls(Limits::default()).await;
        let tcp = TcpStream::connect((HOST, relay.relay.server.port())).await.unwrap();
        let (mut reader, mut writer) = tls_handshake(&relay, tcp).await.unwrap();
        let identity = Identity::generate();
        writer
            .send(&Message::Hello { username: "alice".into(), identity: *identity.public().raw(), version: PROTOCOL_VERSION })
            .await
            .unwrap();
        assert!(matches!(reader.receive().await.unwrap(), Message::Challenge { .. }));

        let mut old = TcpStream::connect((HOST, relay.relay.server.port())).await.unwrap();
        old.write_all(&tls12_client_hello()).await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), old.read_to_end(&mut answer)).await;
        // A relay speaking 1.2 would go on with a ServerHello (a handshake record, 0x16);
        // this one sends an alert (0x15) and hangs up.
        assert_eq!(answer.first(), Some(&0x15), "{answer:02x?}");
    });
}

#[test]
fn the_relay_speaks_tls_1_3_and_one_deadline_covers_the_handshake_and_the_login() {
    run(async {
        let relay = running_tls(Limits { login_timeout: Duration::from_millis(800), ..Limits::default() }).await;
        let identity = Identity::generate();
        // Each step in time on its own (the handshake at 500 ms, the login 500 ms
        // after it), together past the deadline: the login does not succeed.
        let tcp = TcpStream::connect((HOST, relay.relay.server.port())).await.unwrap();
        sleep(Duration::from_millis(500)).await;
        let (mut reader, mut writer) = tls_handshake(&relay, tcp).await.unwrap();
        writer
            .send(&Message::Hello { username: "slow".into(), identity: *identity.public().raw(), version: PROTOCOL_VERSION })
            .await
            .unwrap();
        let Ok(Message::Challenge { nonce, .. }) = reader.receive().await else { panic!("no challenge") };
        sleep(Duration::from_millis(500)).await;
        let _ = writer.send(&Message::Auth { signature: identity.sign(&auth_payload(&nonce, "slow", HOST)) }).await;
        assert!(!matches!(reader.receive().await, Ok(Message::Welcome)));
        assert!(!relay.relay.server.is_online("slow"));
    });
}

// --- strangers, members and limits ------------------------------------------------------

/// A raw connection from the local address `from` (127.0.0.x).
async fn connect_from(relay: &Relay, from: &str) -> Conn {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let (read, write) = socket.connect(format!("{HOST}:{}", relay.server.port()).parse().unwrap()).await.unwrap().into_split();
    Conn { reader: FrameReader::new(read, Some(Duration::from_secs(2))), writer: FrameWriter::new(write) }
}

/// The server closes the connection within `within`.
async fn closed_within(conn: Conn, within: Duration) -> bool {
    tokio::time::timeout(within, conn.assert_closed()).await.is_ok()
}

/// No limit on new connections (every test connection comes from 127.0.0.x, one network).
const OPEN_DOOR: Limits = Limits { connect_rate: 1e6, connect_burst: 1_000_000, ..Limits::DEFAULT };

#[test]
fn strangers_holding_every_waiting_place_cannot_lock_a_member_out() {
    run(async {
        let alice = Identity::generate();
        let limits = Limits { max_pending: 32, max_pending_per_network: 1000, login_timeout: Duration::from_secs(10), ..OPEN_DOOR };
        let relay = running(limits, Some(vec![("alice", *alice.public())])).await;
        // Twice as many idle connections as the waiting pool holds.
        let mut strangers = Vec::new();
        for i in 0..64 {
            strangers.push(connect_from(&relay, &format!("127.0.0.{}", 2 + i / 8)).await);
        }
        sleep(Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let (_alice, reply) = tokio::time::timeout(Duration::from_secs(1), login(&relay, "alice", &alice)).await.expect("in time");
        assert_eq!(reply, Message::Welcome);
        assert!(started.elapsed() < Duration::from_secs(1));
        // As many as did not fit made room. Not simply the oldest: then someone who opens
        // new ones all the time would close everyone's before they could log in.
        let closing = strangers.into_iter().map(|stranger| tokio::spawn(closed_within(stranger, Duration::from_millis(300))));
        let mut closed = Vec::new();
        for stranger in closing.collect::<Vec<_>>() {
            closed.push(stranger.await.unwrap());
        }
        assert_eq!(closed.iter().filter(|closed| **closed).count(), 64 - 31, "{closed:?}");
        assert!(!closed[..32].iter().all(|closed| *closed), "each of the first 32 stays with a chance of 1 in 3");
    });
}

#[test]
fn a_network_s_oldest_waiting_connection_makes_room_and_fast_connectors_are_turned_away() {
    run(async {
        let relay = running(Limits { max_pending_per_network: 2, login_timeout: Duration::from_secs(10), ..OPEN_DOOR }, None).await;
        let first = connect_from(&relay, "127.0.0.2").await;
        sleep(Duration::from_millis(20)).await;
        let _second = connect_from(&relay, "127.0.0.3").await;
        let _third = connect_from(&relay, "127.0.0.4").await; // same /24: the first makes room
        assert!(closed_within(first, Duration::from_secs(1)).await);

        let limits = Limits { connect_rate: 0.001, connect_burst: 3, login_timeout: Duration::from_secs(10), ..Limits::DEFAULT };
        let relay = running(limits, None).await;
        let mut allowed = Vec::new();
        for _ in 0..3 {
            allowed.push(connect(&relay).await);
        }
        sleep(Duration::from_millis(50)).await;
        assert!(closed_within(connect(&relay).await, Duration::from_secs(1)).await); // before any TLS or login
        assert!(relay.log.lock().unwrap().iter().any(|(_, t)| t == "refusing a connection: its network connects too often"));
        let mut still = allowed.pop().unwrap();
        still
            .send(&Message::Hello { username: "ok".into(), identity: *Identity::generate().public().raw(), version: PROTOCOL_VERSION })
            .await;
        assert!(matches!(still.receive().await, Message::Challenge { .. }));
    });
}

/// A member list that takes its time (a keyring, a file), and counts how
/// many lookups run at once.
struct SlowMembers {
    members: HashMap<String, PublicIdentity>,
    running: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}

impl Contacts for SlowMembers {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.running.fetch_add(1, SeqCst) + 1;
        self.most.fetch_max(now, SeqCst);
        std::thread::sleep(Duration::from_millis(50)); // blocks the thread, as a keyring would
        self.running.fetch_sub(1, SeqCst);
        self.members.get(name).copied()
    }
}

#[test]
fn slow_member_lookups_for_strangers_delay_no_member() {
    run(async {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let members = Arc::new(SlowMembers {
            members: [("alice".to_string(), *alice.public()), ("bob".to_string(), *bob.public())].into(),
            running: Default::default(),
            most: Default::default(),
        });
        let limits = Limits { max_pending: 64, max_pending_per_network: 64, login_timeout: Duration::from_secs(10), ..OPEN_DOOR };
        let relay = Arc::new(running_with(limits, Some(members.clone())).await);
        let (mut b, reply) = login(&relay, "bob", &bob).await;
        assert_eq!(reply, Message::Welcome);
        let (first, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Welcome);
        drop(first);
        assert!(common::until(|| !relay.server.is_online("alice")).await);

        // 50 strangers with keys of their own: each signature is good, each needs a lookup.
        let mut strangers = Vec::new();
        for i in 0..50 {
            let relay = relay.clone();
            strangers.push(tokio::spawn(async move {
                let mut conn = connect(&relay).await;
                conn.reader.read_timeout = Some(Duration::from_secs(10));
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    let stranger = Identity::generate();
                    let name = format!("s{i}");
                    conn.send(&Message::Hello { username: name.clone(), identity: *stranger.public().raw(), version: PROTOCOL_VERSION })
                        .await;
                    let Message::Challenge { nonce, .. } = conn.receive().await else { return };
                    conn.send(&Message::Auth { signature: stranger.sign(&auth_payload(&nonce, &name, HOST)) }).await;
                    let _ = conn.reader.receive().await;
                })
                .await;
            }));
        }
        sleep(Duration::from_millis(200)).await; // the lookups are queued up now
        let started = std::time::Instant::now();
        let (mut a, reply) = tokio::time::timeout(Duration::from_secs(1), login(&relay, "alice", &alice)).await.expect("alice in time");
        assert_eq!(reply, Message::Welcome);
        // Routing goes on meanwhile: no async worker is stuck in a lookup.
        b.send(&cipher("alice")).await;
        assert_eq!(a.receive().await, cipher("bob"));
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        for stranger in strangers {
            stranger.await.unwrap();
        }
        assert_eq!(members.most.load(std::sync::atomic::Ordering::SeqCst), 1);
    });
}

/// Read and discard everything, counting routed messages, until the connection ends.
fn count_routed(mut conn: Conn) -> tokio::task::JoinHandle<usize> {
    tokio::spawn(async move {
        let mut routed = 0;
        while let Ok(message) = conn.reader.receive().await {
            routed += usize::from(message.routed_peer().is_some());
        }
        routed
    })
}

#[test]
fn a_full_queue_bounces_to_the_sender_and_the_recipient_stays() {
    run(async {
        let limits = Limits { max_queue_bytes: 1 << 20, max_queue_bytes_per_sender: 1 << 20, ..Limits::default() };
        let relay = running(limits, None).await;
        let (mut bob, _) = login(&relay, "bob", &Identity::generate()).await; // and never reads
        let (alice, _) = login(&relay, "alice", &Identity::generate()).await;
        let Conn { mut reader, mut writer } = alice;
        let bounced = tokio::spawn(async move {
            loop {
                match reader.receive().await {
                    Ok(Message::Undeliverable { peer }) if peer == "bob" => return true,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
        });
        let big = Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![7; 256 * 1024] };
        for _ in 0..120 {
            if bounced.is_finished() || writer.send(&big).await.is_err() {
                break;
            }
        }
        assert!(tokio::time::timeout(Duration::from_secs(5), bounced).await.unwrap().unwrap(), "alice is told");
        assert!(relay.server.is_online("bob"), "bob is not dropped for alice's flood");
        assert!(matches!(bob.receive().await, Message::Cipher { .. })); // and gets what fitted
    });
}

#[test]
fn a_client_whose_socket_takes_nothing_is_dropped() {
    run(async {
        let limits = Limits { write_stall: Duration::from_millis(300), max_queue_bytes: 1 << 20, ..Limits::default() };
        let relay = running(limits, None).await;
        let (_bob, _) = login(&relay, "bob", &Identity::generate()).await; // never reads
        let (alice, _) = login(&relay, "alice", &Identity::generate()).await;
        let Conn { mut reader, mut writer } = alice;
        let _reading = tokio::spawn(async move { while reader.receive().await.is_ok() {} });
        let big = Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![7; 256 * 1024] };
        let flood = tokio::spawn(async move {
            for _ in 0..120 {
                if writer.send(&big).await.is_err() {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
            writer
        });
        assert!(common::until(|| !relay.server.is_online("bob")).await);
        assert!(relay.log.lock().unwrap().iter().any(|(_, t)| t == "dropping a client: not reading its messages"));
        drop(flood);
    });
}

#[test]
fn reconnecting_does_not_reset_the_rate_limit() {
    run(async {
        let limits = Limits { rate: 1.0, burst: 10, login_burst: 10, ..Limits::default() };
        let relay = running(limits, None).await;
        let (bob, _) = login(&relay, "bob", &Identity::generate()).await;
        let received = count_routed(bob);
        let alice = Identity::generate();
        let mut told = 0;
        for _ in 0..3 {
            // Each connection sends a full burst; the bucket is the user's, not the connection's.
            let (Conn { mut reader, mut writer }, _) = login(&relay, "alice", &alice).await;
            for _ in 0..10 {
                if writer.send(&cipher("bob")).await.is_err() {
                    break;
                }
            }
            while let Ok(message) = reader.receive().await {
                told += usize::from(message == Message::Error { reason: "rate limit exceeded".into() });
            }
        }
        assert_eq!(told, 2, "the second and third connections are cut off");
        drop(relay);
        let received = tokio::time::timeout(Duration::from_secs(5), received).await.unwrap().unwrap();
        assert!(received <= 13, "{received} messages got through, the limit allows 10 and a few");
    });
}

#[test]
fn logging_in_too_often_is_refused_but_strangers_cannot_use_up_a_member_s_logins() {
    run(async {
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let limits = Limits { login_rate: 0.001, login_burst: 2, ..Limits::default() };
        let relay = running(limits, Some(vec![("alice", *alice.public())])).await;
        for _ in 0..5 {
            let (conn, reply) = login(&relay, "alice", &mallory).await; // not alice's key
            assert!(is_error(&reply));
            conn.assert_closed().await;
        }
        for _ in 0..2 {
            let (_conn, reply) = login(&relay, "alice", &alice).await;
            assert_eq!(reply, Message::Welcome);
        }
        let (conn, reply) = login(&relay, "alice", &alice).await;
        assert_eq!(reply, Message::Error { reason: "logging in too often: wait a few seconds".into() });
        conn.assert_closed().await;
    });
}

#[test]
fn a_removed_member_is_disconnected_and_told_why() {
    run(async {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let list: HashMap<String, PublicIdentity> = [("alice".to_string(), *alice.public()), ("bob".to_string(), *bob.public())].into();
        let members = Arc::new(Mutex::new(list));
        let limits = Limits { member_recheck: Duration::from_millis(100), ..Limits::default() };
        let relay = running_with(limits, Some(members.clone())).await;
        let (mut a, _) = login(&relay, "alice", &alice).await;
        let (_b, _) = login(&relay, "bob", &bob).await;
        sleep(Duration::from_millis(250)).await; // rechecked: still members
        assert!(relay.server.is_online("alice") && relay.server.is_online("bob"));
        members.lock().unwrap().remove("alice");
        let started = std::time::Instant::now();
        a.reader.read_timeout = Some(Duration::from_secs(3));
        assert_eq!(a.receive().await, Message::Error { reason: chatty::server::REMOVED.into() });
        a.assert_closed().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(common::until(|| !relay.server.is_online("alice")).await);
        assert!(relay.server.is_online("bob"));
        let (_, reply) = login(&relay, "alice", &alice).await; // and is not let back in
        assert!(is_error(&reply));
    });
}

#[test]
fn the_relay_pings_its_clients() {
    run(async {
        let relay = running(Limits { ping_interval: Duration::from_millis(100), ..Limits::default() }, None).await;
        let (mut alice, _) = login(&relay, "alice", &Identity::generate()).await;
        assert_eq!(alice.receive().await, Message::Ping);
        assert_eq!(alice.receive().await, Message::Ping);
    });
}

#[test]
fn refusals_are_logged_a_few_at_a_time_then_counted() {
    run(async {
        let limits = Limits { connect_rate: 0.001, connect_burst: 1, log_window: Duration::from_millis(500), ..Limits::default() };
        let relay = running(limits, None).await;
        let mut conns = Vec::new();
        for _ in 0..31 {
            conns.push(connect(&relay).await);
        }
        sleep(Duration::from_millis(800)).await;
        let log = relay.log.lock().unwrap().clone();
        let one_by_one = log.iter().filter(|(_, t)| t.starts_with("refusing a connection")).count();
        assert_eq!(one_by_one, 5, "{log:?}");
        assert!(log.iter().any(|(level, t)| *level == Level::Warning && t.starts_with("25 more connection(s) refused")), "{log:?}");
    });
}

#[test]
fn a_bounce_does_not_tell_members_from_strangers() {
    run(async {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let relay = running(Limits::default(), Some(vec![("alice", *alice.public()), ("bob", *bob.public())])).await;
        let (mut a, _) = login(&relay, "alice", &alice).await;
        a.send(&cipher("bob")).await; // a member, offline
        a.send(&cipher("zed")).await; // nobody
        assert_eq!(a.receive().await, Message::Undeliverable { peer: "bob".into() });
        assert_eq!(a.receive().await, Message::Undeliverable { peer: "zed".into() });
    });
}

/// A member list that, for its next `failures` lookups, cannot be read (and reads as empty).
struct FlakyMembers {
    members: HashMap<String, PublicIdentity>,
    failures: std::sync::atomic::AtomicUsize,
}

impl Contacts for FlakyMembers {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        use std::sync::atomic::Ordering::SeqCst;
        // fetch_update is renamed try_update in newer Rust, which 1.89 (our oldest) lacks.
        #[allow(deprecated)]
        let failing = self.failures.fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok();
        if failing {
            None
        } else {
            self.members.get(name).copied()
        }
    }
}

#[test]
fn a_member_list_unreadable_for_a_moment_disconnects_nobody() {
    run(async {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let members = Arc::new(FlakyMembers {
            members: [("alice".to_string(), *alice.public()), ("bob".to_string(), *bob.public())].into(),
            failures: Default::default(),
        });
        let limits = Limits { member_recheck: Duration::from_millis(100), ..Limits::default() };
        let relay = running_with(limits, Some(members.clone())).await;
        let (_a, _) = login(&relay, "alice", &alice).await;
        let (_b, _) = login(&relay, "bob", &bob).await;
        members.failures.store(2, std::sync::atomic::Ordering::SeqCst); // one round's worth
        sleep(Duration::from_millis(500)).await;
        assert_eq!(members.failures.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(relay.server.is_online("alice") && relay.server.is_online("bob"));
    });
}
