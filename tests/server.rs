//! The relay server, driven by hand-made (sometimes malicious) clients.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chatty::crypto::{Identity, PublicIdentity};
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

async fn running(limits: Limits, members: Option<Vec<(&str, PublicIdentity)>>) -> Relay {
    let log = Arc::new(Mutex::new(Vec::new()));
    let records = log.clone();
    let logger: Log = Arc::new(move |level, text: &str| records.lock().unwrap().push((level, text.to_owned())));
    let mut config = RelayConfig::new(HOST, None, logger);
    config.limits = limits;
    let refused = Arc::new(Mutex::new(Vec::new()));
    if let Some(members) = members {
        let members: std::collections::HashMap<String, PublicIdentity> = members.into_iter().map(|(n, k)| (n.to_owned(), k)).collect();
        config.members = Some(Arc::new(members));
        let turned_away = refused.clone();
        config.on_refused = Some(Arc::new(move |name: &str, key| turned_away.lock().unwrap().push((name.to_owned(), key))));
    }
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
        assert!(relay.log.lock().unwrap().iter().any(|(_, t)| t == "login refused: mallory is not a member of this relay"));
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
fn connections_are_capped_per_address_and_in_all() {
    run(async {
        let relay = running(Limits { max_per_ip: 2, ..Limits::default() }, None).await;
        let idle = [connect(&relay).await, connect(&relay).await];
        sleep(Duration::from_millis(50)).await;
        connect(&relay).await.assert_closed().await;
        drop(idle);
        sleep(Duration::from_millis(50)).await;
        let (_alice, reply) = login(&relay, "alice", &Identity::generate()).await; // slots are freed again
        assert_eq!(reply, Message::Welcome);

        let relay = running(Limits { max_connections: 1, ..Limits::default() }, None).await;
        let _first = connect(&relay).await;
        sleep(Duration::from_millis(50)).await;
        connect(&relay).await.assert_closed().await;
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
        let offer = Message::Offer { peer: "bob".into(), ephemeral: [1; 32], signature: [2; 64], reply: true };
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
