//! Chatting through Tor: a stand-in for Tor's SOCKS5 port in front of a real relay.
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use chatty::client::{Client, Security, Target};
use chatty::crypto::Identity;
use chatty::logging;
use chatty::server::{RelayConfig, RelayServer};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A name nothing can resolve: only the proxy knows where it is, so a client
/// that reaches the relay at all went through the proxy, with nothing looked up first.
const RELAY_NAME: &str = "relay.chatty-test.invalid";
const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// What the stand-in Tor was asked: (SOCKS username, address type, name, port).
type Requests = Arc<Mutex<Vec<(String, u8, String, u16)>>>;

/// A SOCKS5 proxy, as Tor's: username and password only, names resolved by
/// itself (here: `RELAY_NAME` is the relay on `relay_port`), then the bytes copied both ways.
async fn fake_tor(relay_port: u16) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind((HOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests: Requests = Arc::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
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
