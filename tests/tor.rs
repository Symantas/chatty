// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatting through Tor: a stand-in for Tor's SOCKS5 port in front of a real relay.
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chatty::client::{Client, Security, Target};
use chatty::crypto::{Identity, PublicIdentity};
use chatty::logging;
use chatty::server::{Limits, RelayConfig, RelayServer};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A name nothing can resolve: only the proxy knows where it is, so a client
/// that reaches the relay at all went through the proxy, with nothing looked up first.
const RELAY_NAME: &str = "relay.chatty-test.invalid";
const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// What the stand-in Tor was asked: (SOCKS username, address type, name, port).
type Requests = Arc<Mutex<Vec<(String, u8, String, u16)>>>;

/// Which Tor circuit the n-th connection comes in on, for a relay behind Tor.
type Circuits = Arc<dyn Fn(usize) -> u32 + Send + Sync>;

/// A SOCKS5 proxy, as Tor's: username and password only, names resolved by
/// itself (here: `RELAY_NAME` is the relay on `relay_port`), then the bytes copied both ways.
async fn fake_tor(relay_port: u16) -> (SocketAddr, Requests) {
    fake_tor_with(relay_port, None).await
}

/// The same, as the Tor of a relay's onion service too: each connection
/// starts with Tor's PROXY header naming its circuit.
async fn fake_tor_with(relay_port: u16, circuits: Option<Circuits>) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind((HOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests: Requests = Arc::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        let mut count = 0;
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
            let circuit = circuits.as_ref().map(|circuits| circuits(count));
            count += 1;
            tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2], "only username and password are offered");
                client.write_all(&[5, 2]).await.unwrap();
                let mut head = [0u8; 2];
                client.read_exact(&mut head).await.unwrap();
                let mut username = vec![0u8; head[1] as usize];
                client.read_exact(&mut username).await.unwrap();
                let mut length = [0u8; 1];
                client.read_exact(&mut length).await.unwrap();
                let mut password = vec![0u8; length[0] as usize];
                client.read_exact(&mut password).await.unwrap();
                client.write_all(&[1, 0]).await.unwrap();
                let mut request = [0u8; 4];
                client.read_exact(&mut request).await.unwrap();
                assert_eq!(request[..3], [5, 1, 0]);
                let name = match request[3] {
                    3 => {
                        client.read_exact(&mut length).await.unwrap();
                        let mut name = vec![0u8; length[0] as usize];
                        client.read_exact(&mut name).await.unwrap();
                        String::from_utf8(name).unwrap()
                    }
                    other => panic!("an address (type {other}) instead of a name: it was looked up outside Tor"),
                };
                let mut port = [0u8; 2];
                client.read_exact(&mut port).await.unwrap();
                let port = u16::from_be_bytes(port);
                seen.lock().unwrap().push((String::from_utf8(username).unwrap(), 3, name.clone(), port));
                if name != RELAY_NAME {
                    client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap(); // host unreachable
                    return;
                }
                let mut relay = TcpStream::connect((HOST, relay_port)).await.unwrap();
                if let Some(id) = circuit {
                    // exactly as Tor writes it
                    let header = format!("PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 7878\r\n", id >> 16, id & 0xffff, id & 0xffff);
                    relay.write_all(header.as_bytes()).await.unwrap();
                }
                client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
            });
        }
    });
    (address, requests)
}

async fn relay() -> RelayServer {
    RelayServer::start(RelayConfig::new(RELAY_NAME, None, logging::silent()), HOST, 0).await.unwrap()
}

fn through(proxy: Option<SocketAddr>, host: &str, port: u16) -> Target {
    let mut target = Target::new(host, port, Security::Plain);
    target.proxy = proxy;
    target
}

#[test]
fn friends_chat_through_tor_and_the_relay_name_is_never_looked_up_here() {
    run(async {
        let mut server = relay().await;
        let (proxy, requests) = fake_tor(server.port()).await;
        let (alice_id, bob_id) = (Arc::new(Identity::generate()), Arc::new(Identity::generate()));
        let contacts = |name: &str, key: &Identity| Arc::new(Mutex::new(HashMap::from([(name.to_owned(), *key.public())])));
        let target = through(Some(proxy), RELAY_NAME, server.port());
        let alice_events = Arc::new(Recorder::default());
        let bob_events = Arc::new(Recorder::default());
        let alice = Client::connect("alice", alice_id.clone(), contacts("bob", &bob_id), alice_events.clone(), None, fast(), &target)
            .await
            .unwrap();
        let bob =
            Client::connect("bob", bob_id.clone(), contacts("alice", &alice_id), bob_events.clone(), None, fast(), &target).await.unwrap();
        alice.send(&direct("bob"), "hello over tor").await.unwrap();
        assert_eq!(bob_events.next_text().await, "hello over tor");
        bob.send(&direct("alice"), "and back").await.unwrap();
        assert_eq!(alice_events.next_text().await, "and back");

        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "one connection each, both through Tor");
        assert!(requests.iter().all(|(_, kind, name, port)| *kind == 3 && name == RELAY_NAME && *port == server.port()));
        // separate credentials: Tor keeps them on separate circuits
        assert_ne!(requests[0].0, requests[1].0);
        alice.close().await;
        bob.close().await;
        server.stop().await;
    });
}

#[test]
fn with_tor_on_a_stopped_tor_means_no_connection_never_a_direct_one() {
    run(async {
        let mut server = relay().await;
        // a port nothing listens on
        let closed = TcpListener::bind((HOST, 0)).await.unwrap().local_addr().unwrap();
        // The relay runs, but its name resolves nowhere but in Tor: a fallback
        // to a direct connection would fail on the lookup, with another message.
        let target = through(Some(closed), RELAY_NAME, server.port());
        let error =
            match Client::connect("alice", Arc::new(Identity::generate()), live(), Arc::new(Recorder::default()), None, fast(), &target)
                .await
            {
                Err(error) => error,
                Ok(_) => panic!("connected without Tor"),
            };
        assert!(error.message.contains("Is Tor running?"), "{}", error.message);
        server.stop().await;
    });
}

#[test]
fn an_onion_relay_is_never_dialed_without_tor() {
    run(async {
        let target = through(None, ONION, 7878);
        let error =
            match Client::connect("alice", Arc::new(Identity::generate()), live(), Arc::new(Recorder::default()), None, fast(), &target)
                .await
            {
                Err(error) => error,
                Ok(_) => panic!("reached an onion service without Tor"),
            };
        assert!(error.message.contains("only Tor can reach it"), "{}", error.message);
    });
}

#[test]
fn an_onion_relay_goes_to_tor_by_name() {
    run(async {
        let (proxy, requests) = fake_tor(1).await;
        let target = through(Some(proxy), ONION, 7878);
        let error =
            match Client::connect("alice", Arc::new(Identity::generate()), live(), Arc::new(Recorder::default()), None, fast(), &target)
                .await
            {
                Err(error) => error,
                Ok(_) => panic!("the stand-in Tor knows no onion services"),
            };
        assert!(error.message.contains("Tor could not reach it"), "{}", error.message);
        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!((requests[0].1, requests[0].2.as_str(), requests[0].3), (3, ONION, 7878));
    });
}

fn live() -> Arc<Mutex<HashMap<String, chatty::crypto::PublicIdentity>>> {
    Arc::new(Mutex::new(HashMap::new()))
}

/// A relay behind Tor, where a network, or a circuit, may open one connection (and hardly another).
async fn onion_relay() -> (RelayServer, u16) {
    let mut config = RelayConfig::new(RELAY_NAME, None, logging::silent());
    config.limits = Limits { connect_rate: 0.001, connect_burst: 1, circuit_rate: 0.001, circuit_burst: 1, ..Limits::default() };
    let mut server = RelayServer::start(config, HOST, 0).await.unwrap();
    let tor_port = server.accept_from_tor().await.unwrap();
    (server, tor_port)
}

async fn join(
    name: &str,
    identity: &Arc<Identity>,
    contacts: Arc<Mutex<HashMap<String, PublicIdentity>>>,
    target: &Target,
) -> Option<(Client, Arc<Recorder>)> {
    let events = Arc::new(Recorder::default());
    let client = Client::connect(name, identity.clone(), contacts, events.clone(), None, fast(), target).await.ok()?;
    Some((client, events))
}

#[test]
fn behind_tor_each_circuit_has_its_own_limits() {
    run(async {
        let (mut server, tor_port) = onion_relay().await;
        let (proxy, _) = fake_tor_with(tor_port, Some(Arc::new(|n| n as u32 + 1))).await;
        let target = through(Some(proxy), RELAY_NAME, tor_port);
        let (alice_id, bob_id) = (Arc::new(Identity::generate()), Arc::new(Identity::generate()));
        let knows = |name: &str, key: &Identity| Arc::new(Mutex::new(HashMap::from([(name.to_owned(), *key.public())])));
        // Every connection comes from 127.0.0.1; with one connection per network, the
        // second friend would be refused if 127.0.0.1 were the network.
        let (alice, _) = join("alice", &alice_id, knows("bob", &bob_id), &target).await.expect("alice, on circuit 1");
        let (_bob, bob_events) = join("bob", &bob_id, knows("alice", &alice_id), &target).await.expect("bob, on circuit 2");
        alice.send(&direct("bob"), "through an onion").await.unwrap();
        assert_eq!(bob_events.next_text().await, "through an onion");
        server.stop().await;
    });
}

#[test]
fn behind_tor_one_circuit_is_limited_like_one_network() {
    run(async {
        let (mut server, tor_port) = onion_relay().await;
        let (proxy, _) = fake_tor_with(tor_port, Some(Arc::new(|_| 7))).await;
        let target = through(Some(proxy), RELAY_NAME, tor_port);
        let first = Arc::new(Identity::generate());
        assert!(join("alice", &first, live(), &target).await.is_some());
        let second = Arc::new(Identity::generate());
        assert!(join("bob", &second, live(), &target).await.is_none(), "a second connection on the same circuit, past its limit");
        server.stop().await;
    });
}

/// Through Tor every step takes longer, so a login may.
#[test]
fn a_login_through_tor_has_more_time() {
    run(async {
        let mut config = RelayConfig::new(RELAY_NAME, None, logging::silent());
        let (short, long) = (Duration::from_millis(200), Duration::from_millis(1200));
        config.limits = Limits { login_timeout: short, onion_login_timeout: long, ..Limits::default() };
        assert!(Limits::default().onion_login_timeout > Limits::default().login_timeout);
        let mut server = RelayServer::start(config, HOST, 0).await.unwrap();
        let tor_port = server.accept_from_tor().await.unwrap();
        // Says nothing, and waits until the relay hangs up.
        let silent = |port, header: &'static str| async move {
            let mut tcp = TcpStream::connect((HOST, port)).await.unwrap();
            tcp.write_all(header.as_bytes()).await.unwrap();
            let start = std::time::Instant::now();
            let _ = tokio::time::timeout(TIMEOUT, tcp.read_to_end(&mut Vec::new())).await.expect("the relay hangs up");
            start.elapsed()
        };
        let (direct, onion) =
            tokio::join!(silent(server.port(), ""), silent(tor_port, "PROXY TCP6 fc00:dead:beef:4dad::0:7 ::1 65535 42\r\n"));
        assert!(direct < long && onion >= long - short, "{direct:?} {onion:?}");
        server.stop().await;
    });
}

#[test]
fn the_tor_port_closes_a_connection_without_tors_header() {
    run(async {
        let (mut server, tor_port) = onion_relay().await;
        // to the Tor port without the header (as a program on this computer could
        // connect): the same relay name, so the header is all that is missing
        let (headerless, _) = fake_tor(tor_port).await;
        assert!(join("alice", &Arc::new(Identity::generate()), live(), &through(Some(headerless), RELAY_NAME, tor_port)).await.is_none());
        // the relay's own port works as before
        let (plain, _) = fake_tor(server.port()).await;
        assert!(join("bob", &Arc::new(Identity::generate()), live(), &through(Some(plain), RELAY_NAME, server.port())).await.is_some());
        server.stop().await;
    });
}

/// With a real `tor` (skipped where none is installed): the onion service is
/// set up, and keeps its address when Tor starts again.
#[test]
fn a_real_tor_runs_the_onion_service_and_keeps_its_address() {
    if std::process::Command::new("tor").arg("--version").output().is_err() {
        eprintln!("tor is not installed: skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let first = chatty::tor::OnionService::start(dir.path(), 7878, 1, false, logging::silent()).unwrap();
    let address = first.address.clone();
    assert_eq!(chatty::tor::check_onion(&address), Ok(()));
    drop(first);
    let again = chatty::tor::OnionService::start(dir.path(), 7878, 1, false, logging::silent()).unwrap();
    assert_eq!(again.address, address, "the same keys, so the same address");
}

/// With a real `tor` (skipped where none is installed): the onion service's
/// Tor also gives a SOCKS port on this computer, which answers as Tor's does.
#[test]
fn a_real_tor_gives_its_own_socks_port_too() {
    if std::process::Command::new("tor").arg("--version").output().is_err() {
        eprintln!("tor is not installed: skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let service = chatty::tor::OnionService::start(dir.path(), 7878, 1, true, logging::silent()).unwrap();
    let socks = service.socks.expect("a SOCKS port");
    assert!(socks.ip().is_loopback(), "{socks}");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(chatty::tor::probe(socks)).unwrap();
    let other = tempfile::tempdir().unwrap();
    let without = chatty::tor::OnionService::start(other.path(), 7878, 1, false, logging::silent()).unwrap();
    assert_eq!(without.socks, None);
}
