// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatting through Tor: a stand-in for Tor's SOCKS5 port in front of a real relay.
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chatty::client::{Client, Security, Target};
use chatty::crypto::{PublicIdentity, Signer};
use chatty::logging;
use chatty::server::{Limits, RelayConfig, RelayServer};
#[cfg(unix)]
use chatty::tor::WayOut;
use chatty::tor::{FindTor, OnionService, Place};
use chatty::tor_auth::{nobody, Access, ClientKey, ClientSecret, FindAccess};
#[cfg(unix)]
use chatty::tor_bundle::Program;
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
    RelayServer::start(RelayConfig::new(RELAY_NAME, host(), None, logging::silent()), HOST, 0).await.unwrap()
}

fn through(proxy: Option<SocketAddr>, relay: &str, port: u16) -> Target {
    let mut target = Target::new(relay, port, Security::Plain, *host().public());
    target.proxy = proxy.map(Place::from);
    target
}

#[test]
fn friends_chat_through_tor_and_the_relay_name_is_never_looked_up_here() {
    run(async {
        let mut server = relay().await;
        let (proxy, requests) = fake_tor(server.port()).await;
        let (alice_id, bob_id) = (Arc::new(Signer::generate()), Arc::new(Signer::generate()));
        let contacts = |name: &str, key: &Signer| Arc::new(Mutex::new(HashMap::from([(name.to_owned(), *key.public())])));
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
        let error = match Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live(),
            Arc::new(Recorder::default()),
            None,
            fast(),
            &target,
        )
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
        let error = match Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live(),
            Arc::new(Recorder::default()),
            None,
            fast(),
            &target,
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("reached an onion service without Tor"),
        };
        assert!(error.message.contains("only Tor can reach it"), "{}", error.message);
    });
}

#[test]
fn nothing_but_this_computer_is_dialed_without_tor() {
    run(async {
        // Addresses that lead nowhere, and names that would be looked up: each is refused before that.
        for host in ["192.0.2.1", "2001:db8::1", "0.0.0.0", "10.0.0.1", RELAY_NAME, "localhost", "127.0.0.1.chatty-test.invalid"] {
            let asked = std::time::Instant::now();
            let me = Arc::new(Signer::generate());
            let result =
                Client::connect("alice", me, live(), Arc::new(Recorder::default()), None, fast(), &through(None, host, 7878)).await;
            let error = result.err().expect("nothing to reach there");
            assert!(error.message.contains("only Tor can reach it"), "{host}: {}", error.message);
            assert!(asked.elapsed() < Duration::from_secs(1), "{host}: it tried");
        }
    });
}

#[test]
fn an_onion_relay_goes_to_tor_by_name() {
    run(async {
        let (proxy, requests) = fake_tor(1).await;
        let target = through(Some(proxy), ONION, 7878);
        let error = match Client::connect(
            "alice",
            Arc::new(Signer::generate()),
            live(),
            Arc::new(Recorder::default()),
            None,
            fast(),
            &target,
        )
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
    let mut config = RelayConfig::new(RELAY_NAME, host(), None, logging::silent());
    config.limits = Limits { connect_rate: 0.001, connect_burst: 1, circuit_rate: 0.001, circuit_burst: 1, ..Limits::default() };
    let mut server = RelayServer::start(config, HOST, 0).await.unwrap();
    let tor_port = server.accept_from_tor(None).await.unwrap().port().unwrap();
    (server, tor_port)
}

async fn join(
    name: &str,
    identity: &Arc<Signer>,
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
        let (alice_id, bob_id) = (Arc::new(Signer::generate()), Arc::new(Signer::generate()));
        let knows = |name: &str, key: &Signer| Arc::new(Mutex::new(HashMap::from([(name.to_owned(), *key.public())])));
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
        let first = Arc::new(Signer::generate());
        assert!(join("alice", &first, live(), &target).await.is_some());
        let second = Arc::new(Signer::generate());
        assert!(join("bob", &second, live(), &target).await.is_none(), "a second connection on the same circuit, past its limit");
        server.stop().await;
    });
}

/// Through Tor every step takes longer, so a login may.
#[test]
fn a_login_through_tor_has_more_time() {
    run(async {
        let mut config = RelayConfig::new(RELAY_NAME, host(), None, logging::silent());
        let (short, long) = (Duration::from_millis(200), Duration::from_millis(1200));
        config.limits = Limits { login_timeout: short, onion_login_timeout: long, ..Limits::default() };
        assert!(Limits::default().onion_login_timeout > Limits::default().login_timeout);
        let mut server = RelayServer::start(config, HOST, 0).await.unwrap();
        let tor_port = server.accept_from_tor(None).await.unwrap().port().unwrap();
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
        assert!(join("alice", &Arc::new(Signer::generate()), live(), &through(Some(headerless), RELAY_NAME, tor_port)).await.is_none());
        // the relay's own port works as before
        let (plain, _) = fake_tor(server.port()).await;
        assert!(join("bob", &Arc::new(Signer::generate()), live(), &through(Some(plain), RELAY_NAME, server.port())).await.is_some());
        server.stop().await;
    });
}

/// A real Tor, checked as Chatty checks it. In CI: Chatty's own, from torproject.org,
/// got as Chatty gets it. Elsewhere the one Chatty would run; without one, None (the test is skipped).
fn real_tor() -> Option<FindTor> {
    if std::env::var_os("CI").is_some() {
        return Some(Arc::new(|| chatty::tor_bundle::own_in(&data_with_tor().join("chatty/tor"))));
    }
    match chatty::tor_bundle::locate() {
        Ok(_) => Some(Arc::new(chatty::tor_bundle::locate)),
        Err(why) => {
            eprintln!("skipped: {why}");
            None
        }
    }
}

fn service(find: &FindTor, dir: &Path, socks: bool, log: logging::Log) -> Result<OnionService, String> {
    OnionService::start_with(find.clone(), dir, 7878, Place::here(1), socks, nobody(), log)
}

/// With a real `tor` (see `real_tor`): the onion service is
/// set up, and keeps its address when Tor starts again.
#[test]
fn a_real_tor_runs_the_onion_service_and_keeps_its_address() {
    let Some(tor) = real_tor() else { return };
    let dir = tempfile::tempdir().unwrap();
    // Not Chatty's settings: they must not be read.
    std::fs::create_dir(dir.path().join("tor")).unwrap();
    for name in ["torrc", "torrc-defaults"] {
        std::fs::write(dir.path().join("tor").join(name), "NoSuchSetting 1\n").unwrap();
    }
    let first = service(&tor, dir.path(), false, logging::silent()).unwrap();
    let address = first.address.clone();
    assert_eq!(chatty::tor::check_onion(&address), Ok(()));
    drop(first);
    let again = service(&tor, dir.path(), false, logging::silent()).unwrap();
    assert_eq!(again.address, address, "the same keys, so the same address");
}

/// With a real `tor` (see `real_tor`): the onion service's
/// Tor also gives a SOCKS port on this computer, which answers as Tor's does.
#[test]
fn a_real_tor_gives_its_own_socks_port_too() {
    let Some(tor) = real_tor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let with = service(&tor, dir.path(), true, logging::silent()).unwrap();
    let socks = with.socks.clone().expect("a SOCKS port");
    assert!(socks.port().is_none_or(|_| socks.to_string().starts_with("127.0.0.1:")), "{socks}");
    assert_eq!(socks.port().is_none(), cfg!(target_os = "linux"), "a socket file, where Chatty can: {socks}");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(chatty::tor::probe(&socks)).unwrap();
    let other = tempfile::tempdir().unwrap();
    let without = service(&tor, other.path(), false, logging::silent()).unwrap();
    assert_eq!(without.socks, None);
}

/// With a real `tor` (see `real_tor`): it takes the settings for bridges, and starts their
/// disguise from a folder with a space in its name. (The bridge leads nowhere: Tor does not connect.)
#[test]
fn a_real_tor_takes_bridges() {
    let Some(tor) = real_tor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let bridge = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    let disguised = tor().unwrap().transports.is_some();
    let line = if disguised { format!("obfs4 {bridge} cert={} iat-mode=0", "A".repeat(70)) } else { bridge.to_owned() };
    std::fs::write(dir.path().join("identity.key"), "").unwrap(); // a Chatty folder
    let relay = dir.path().join("in bóx");
    std::fs::create_dir(&relay).unwrap();
    std::fs::write(dir.path().join("bridges.txt"), line).unwrap();
    let (log, said) = recorded();
    let _service = service(&tor, &relay, false, log).unwrap();
    wait_for(&said, "only through your bridges (1)");
    std::thread::sleep(Duration::from_secs(1));
    #[cfg(target_os = "linux")]
    {
        // As the system's Tor is told to read its settings again: this one is started again instead
        // (the friends' keys are gone from its folder), and must keep to its bridges.
        let process = running_tor(&relay);
        assert!(signal(&process, "-HUP"));
        wait_for(&said, "Tor runs again");
        let process = running_tor(&relay);
        std::thread::sleep(Duration::from_secs(1));
        // (Chatty starts lyrebird itself, so it is no child of Tor's)
        let kept = !disguised || has_child(&std::process::id().to_string(), "lyrebird");
        assert!(signal(&process, "-0") && kept, "it goes on, and so does its disguise");
    }
    std::thread::sleep(Duration::from_secs(2));
    let said = said.lock().unwrap().join("\n");
    assert!(!said.contains("Tor is connected"), "{said}");
    for trouble in ["Tor stopped", "Failed to", "failed to launch", "Managed proxy", "Could not launch"] {
        assert!(!said.contains(trouble), "{said}");
    }
}

/// A log that keeps what it is told.
fn recorded() -> (logging::Log, Arc<Mutex<Vec<String>>>) {
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let kept = said.clone();
    (Arc::new(move |_, text| kept.lock().unwrap().push(text.to_owned())), said)
}

fn wait_for(said: &Mutex<Vec<String>>, text: &str) {
    let start = std::time::Instant::now();
    while !said.lock().unwrap().iter().any(|line| line.contains(text)) {
        assert!(start.elapsed() < TIMEOUT, "it never said {text:?}: {:?}", said.lock().unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A `tor` in `dir` that does nothing. It notes its process in `dir/pid`, and what it was
/// asked for, one line for each start, in `dir/args`; with a file `dir/broken`, it stops at once.
#[cfg(unix)]
fn idle_tor(dir: &Path) -> FindTor {
    let program = dir.join("idle-tor");
    let script = format!(
        r#"#!/bin/sh
echo "$*" >> '{dir}/args'
cat >> '{dir}/stdin'
[ ! -e '{dir}/broken' ] || {{ echo '[err] broken'; exit 1; }}
while [ $# -gt 0 ]; do
    case "$1" in
        --SocksPort) socks=$2 ;;
        --HiddenServiceDir) keys=$2 ;;
    esac
    shift
done
case "$socks" in unix:*) socks=$(echo "$socks" | sed 's/^unix:"\(.*\)".*$/\1/') ;; esac
socks=${{socks%% ExtendedErrors}}
[ -e "$keys/authorized_clients/nobody.auth" ] || {{ echo '[err] a public service'; exit 1; }}
cat "$keys"/authorized_clients/*.auth > '{dir}/authorized'
cat "$keys"/../tor/friends/* > '{dir}/friends' 2>/dev/null
[ ! -e '{dir}/refuse' ] || echo '[warn] Client authorization encoded base32 public key length is invalid: x'
[ "$socks" != 127.0.0.1:auto ] || socks=127.0.0.1:4242
[ -e "$keys/hostname" ] || echo {ONION} > "$keys/hostname"
echo $$ > '{dir}/pid.new' && mv '{dir}/pid.new' '{dir}/pid'
echo "[notice] Opened Socks listener connection (ready) on $socks"
echo "[notice] Bootstrapped 5% (conn): Connecting"
exec sleep 300
"#,
        dir = dir.display()
    );
    // written by another program: one this program had open could not be run while another test starts one
    let mut shell = std::process::Command::new("sh");
    shell.args(["-c", r#"printf %s "$1" > "$2" && chmod 700 "$2""#, "sh", &script]).arg(&program);
    assert!(shell.status().unwrap().success());
    Arc::new(move || Ok(Program { path: program.clone().into_os_string(), libraries: None, transports: None, own: false }))
}

/// Where the Tor of [`idle_tor`] says that it takes connections, if its inbox is in `relay_dir`.
#[cfg(unix)]
fn first_place(relay_dir: &Path) -> Place {
    if cfg!(target_os = "linux") {
        Place::Socket(relay_dir.join("tor/socks.sock"))
    } else {
        Place::here(4242)
    }
}

#[cfg(unix)]
fn pid(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("pid")).unwrap().trim().to_owned()
}

#[cfg(unix)]
fn signal(pid: &str, signal: &str) -> bool {
    std::process::Command::new("kill").args([signal, pid]).stderr(std::process::Stdio::null()).status().unwrap().success()
}

#[cfg(unix)]
#[test]
fn a_tor_that_dies_is_started_again_on_the_same_port() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let (log, said) = recorded();
    let running = service(&tor, &dir.path().join("inbox"), true, log).unwrap();
    assert_eq!((running.address.as_str(), running.socks.clone()), (ONION, Some(first_place(&dir.path().join("inbox")))));
    let first = pid(dir.path());
    assert!(signal(&first, "-KILL"));
    wait_for(&said, "Tor runs again");
    let second = pid(dir.path());
    assert_ne!(first, second);
    let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
    let ports: Vec<&str> = args.lines().map(|line| line.split("--SocksPort ").nth(1).unwrap().split(" Ext").next().unwrap()).collect();
    if cfg!(target_os = "linux") {
        assert_eq!(ports, vec![format!("unix:\"{}\"", first_place(&dir.path().join("inbox"))); 2], "no port that others could use");
    } else {
        assert_eq!(ports, ["127.0.0.1:auto", "127.0.0.1:4242"], "who uses the first port goes on using it");
    }
    drop(running);
    assert!(!signal(&second, "-0"), "it ends with the service");
}

#[cfg(unix)]
#[test]
fn a_service_that_is_dropped_starts_no_more_tors() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let (log, said) = recorded();
    let running = service(&tor, &dir.path().join("inbox"), false, log).unwrap();
    std::fs::write(dir.path().join("broken"), "").unwrap();
    assert!(signal(&pid(dir.path()), "-KILL"));
    wait_for(&said, "Tor does not start again yet");
    let start = std::time::Instant::now();
    drop(running); // while it waits to try once more
    assert!(start.elapsed() < Duration::from_secs(2));
    let starts = || std::fs::read_to_string(dir.path().join("args")).unwrap().lines().count();
    let before = starts();
    std::thread::sleep(Duration::from_secs(6)); // past the next try
    assert_eq!(starts(), before);
}

#[cfg(unix)]
#[test]
fn a_tor_with_other_keys_is_not_kept() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let (log, said) = recorded();
    let _running = service(&tor, &dir.path().join("inbox"), false, log).unwrap();
    std::fs::write(dir.path().join("inbox/onion/hostname"), format!("a{}", &ONION[1..])).unwrap();
    assert!(signal(&pid(dir.path()), "-KILL"));
    wait_for(&said, "keys were changed");
    assert!(!signal(&pid(dir.path()), "-0"));
}

#[cfg(unix)]
#[test]
fn tor_never_starts_again_without_its_bridges() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let bridge = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    std::fs::write(dir.path().join("bridges.txt"), bridge).unwrap();
    std::fs::write(dir.path().join("identity.key"), "").unwrap(); // a Chatty folder
    let (log, said) = recorded();
    let _running = service(&tor, &dir.path().join("inbox"), false, log).unwrap();
    let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
    assert_eq!(read("stdin"), format!("UseBridges 1\nBridge {bridge}\n"));
    assert!(!read("args").contains("192.0.2.1"), "a program's arguments are for everyone on the computer to see");
    std::fs::remove_file(dir.path().join("bridges.txt")).unwrap();
    assert!(signal(&pid(dir.path()), "-KILL"));
    wait_for(&said, "bridges are gone");
    assert_eq!(read("args").lines().count(), 1, "started once only");
}

/// With a real `tor` (see `real_tor`): killed, it opens the same SOCKS port again, and answers there.
/// (On Linux, where its process is easy to find.)
#[cfg(target_os = "linux")]
#[test]
fn a_real_tor_that_dies_answers_again_on_the_same_port() {
    let Some(tor) = real_tor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (log, said) = recorded();
    let running = service(&tor, dir.path(), true, log).unwrap();
    let tor = running_tor(dir.path());
    assert!(signal(&tor, "-KILL"));
    wait_for(&said, "Tor runs again");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(chatty::tor::probe(running.socks.as_ref().unwrap())).unwrap();
}

/// The process of the Tor whose data is in `relay_dir`.
#[cfg(target_os = "linux")]
fn running_tor(relay_dir: &Path) -> String {
    let data = relay_dir.join("tor").display().to_string();
    let process = |entry: std::fs::DirEntry| {
        let arguments = std::fs::read(entry.path().join("cmdline")).ok()?;
        let ours = arguments.split(|&b| b == 0).any(|argument| argument == data.as_bytes());
        ours.then(|| entry.file_name().into_string().unwrap())
    };
    std::fs::read_dir("/proc").unwrap().flatten().find_map(process).expect("the running tor")
}

/// Whether a program that calls itself `name` runs, started by `process`.
#[cfg(target_os = "linux")]
fn has_child(process: &str, name: &str) -> bool {
    let ours = |entry: std::fs::DirEntry| {
        let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
        let arguments = std::fs::read(entry.path().join("cmdline")).ok()?;
        Some(stat.rsplit_once(')')?.1.split_whitespace().nth(1)? == process && arguments.split(|&b| b == 0).next()? == name.as_bytes())
    };
    std::fs::read_dir("/proc").unwrap().flatten().filter_map(ours).any(|ours| ours)
}

/// Who has access, and a way to change it.
fn changing_access() -> (FindAccess, Arc<Mutex<Access>>) {
    let access: Arc<Mutex<Access>> = Arc::default();
    let now = access.clone();
    (Arc::new(move || now.lock().unwrap().clone()), access)
}

fn client(byte: u8) -> ClientKey {
    ClientSecret::new(|secret| *secret = [byte; 32]).public()
}

#[cfg(unix)]
#[test]
fn a_friend_who_comes_or_goes_starts_tor_again_and_quietly() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let (find, access) = changing_access();
    let loud: Arc<Mutex<Vec<String>>> = Arc::default();
    let warned = loud.clone();
    let log: logging::Log = Arc::new(move |level, text| {
        if level >= logging::Level::Warning {
            warned.lock().unwrap().push(text.to_owned());
        }
    });
    let running = OnionService::start_with(tor, &dir.path().join("inbox"), 7878, Place::here(1), true, find, log).unwrap();
    let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
    let keys = || read("authorized").matches("descriptor:x25519:").count();
    let next = |before: &str| {
        let start = std::time::Instant::now();
        while pid(dir.path()) == before {
            assert!(start.elapsed() < TIMEOUT, "Tor is not started again");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!runs(before), "the Tor that knew others has ended");
        pid(dir.path())
    };
    let first = pid(dir.path());
    assert_eq!((keys(), read("friends").as_str()), (1, ""), "nobody, but that never means everybody");

    let secret = Arc::new(ClientSecret::new(|secret| *secret = [9; 32]));
    *access.lock().unwrap() = Access { friends: [client(1), client(2)].into(), inboxes: [ONION.into()].into(), secret: Some(secret) };
    let second = next(&first);
    assert_eq!(keys(), 3);
    assert!(read("friends").starts_with(&format!("{}:descriptor:x25519:", &ONION[..56])));
    let bobs = chatty::tor_auth::base32(&client(1));
    assert!(read("authorized").contains(&bobs));
    assert!(!read("args").contains(&bobs) && read("args").contains("--ClientOnionAuthDir"), "no key is an argument");

    access.lock().unwrap().friends.remove(&client(1));
    let third = next(&second);
    assert!(keys() == 2 && !read("authorized").contains(&bobs));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(pid(dir.path()), third, "started again only when something changed");
    assert_eq!(*loud.lock().unwrap(), Vec::<String>::new());
    let ports: Vec<String> =
        read("args").lines().map(|line| line.split("--SocksPort ").nth(1).unwrap().split(" Ext").next().unwrap().to_owned()).collect();
    assert!(ports.len() >= 2 && ports[ports.len() - 2] == ports[ports.len() - 1], "at the same place: {ports:?}");
    assert_eq!(*running.restarts.borrow(), 2, "who uses it is told");
    drop(running);
}

#[cfg(unix)]
#[test]
fn a_tor_that_leaves_out_a_key_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    std::fs::write(dir.path().join("refuse"), "").unwrap();
    let error = service(&tor, &dir.path().join("inbox"), false, logging::silent()).err().expect("refused");
    assert!(error.contains("did not take the keys"), "{error}");
    std::thread::sleep(Duration::from_millis(200));
    assert!(!dir.path().join("pid").exists() || !runs(&pid(dir.path())));
}

/// With a real `tor` (see `real_tor`): it takes the keys as Chatty writes them, without
/// a word about any, and is started again when a friend goes.
#[test]
fn a_real_tor_takes_the_keys_of_friends() {
    let Some(tor) = real_tor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (find, access) = changing_access();
    let secret = Arc::new(ClientSecret::new(|secret| *secret = [9; 32]));
    let friends = (1..40).map(client).collect();
    *access.lock().unwrap() = Access { friends, inboxes: [ONION.into()].into(), secret: Some(secret) };
    let (log, said) = recorded();
    let running = OnionService::start_with(tor.clone(), dir.path(), 7878, Place::here(1), true, find, log).unwrap();
    let address = running.address.clone();
    assert_eq!(std::fs::read_dir(dir.path().join("onion/authorized_clients")).unwrap().count(), 1);
    access.lock().unwrap().friends.clear();
    wait_for(&said, "Tor runs again");
    assert_eq!(running.address, address);
    let said = said.lock().unwrap().join("\n");
    assert!(!said.to_lowercase().contains("client authorization") && !said.to_lowercase().contains("permission"), "{said}");
}

/// CHATTY_TOR may name a script that starts the real one: both end, and at once.
#[cfg(unix)]
#[test]
fn a_tor_behind_a_script_ends_with_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let tor = idle_tor(dir.path());
    let script = dir.path().join("around");
    let mut shell = std::process::Command::new("sh");
    shell.args(["-c", r#"printf '#!/bin/sh\n"%s/idle-tor" "$@"\nexit 1\n' "$1" > "$2" && chmod 700 "$2""#, "sh"]);
    assert!(shell.arg(dir.path()).arg(&script).status().unwrap().success());
    drop(tor);
    let around: FindTor =
        Arc::new(move || Ok(Program { path: script.clone().into_os_string(), libraries: None, transports: None, own: false }));
    let running = service(&around, &dir.path().join("inbox"), false, logging::silent()).unwrap();
    let real = pid(dir.path());
    let start = std::time::Instant::now();
    drop(running);
    assert!(start.elapsed() < Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(200));
    assert!(!runs(&real));
}

/// Whether a process runs (one that ended, and that nobody asked about yet, does not).
#[cfg(unix)]
fn runs(pid: &str) -> bool {
    let state = std::process::Command::new("ps").args(["-o", "stat=", "-p", pid]).output().unwrap();
    state.stdout.first().is_some_and(|state| *state != b'Z')
}

/// A Tor to go out through offers no onion service, ends with its value, and leaves nothing behind.
#[cfg(unix)]
#[test]
fn a_way_out_offers_no_service_and_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("kept");
    std::fs::create_dir(&folder).unwrap();
    let tor = |last: &str| {
        let path = dir.path().join("way-out-tor");
        let (pid, args) = (dir.path().join("pid"), dir.path().join("args"));
        let script = format!(
            "#!/bin/sh\necho $$ > '{}'\necho \"$*\" > '{}'\n\
             {SAYS_ITS_SOCKS}\n\
             echo '[notice] Bootstrapped 5% (conn): Connecting'\n{last}\n",
            pid.display(),
            args.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Program { path: path.into_os_string(), libraries: None, transports: None, own: false }
    };
    let way = WayOut::start(tor("sleep 1; echo '[notice] Bootstrapped 100% (done): Done'; exec sleep 300"), &folder).unwrap();
    assert_eq!(way.socks.port(), if cfg!(target_os = "linux") { None } else { Some(9) });
    let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
    assert!(
        args.contains(if cfg!(target_os = "linux") { "--SocksPort unix:" } else { "--SocksPort 127.0.0.1:auto" })
            && !args.contains("HiddenService"),
        "{args}"
    );
    assert!(signal(&pid(dir.path()), "-0"));
    drop(way);
    assert!(!signal(&pid(dir.path()), "-0"), "it goes on");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    let error = WayOut::start(tor("sleep 1; exit 3"), &folder).err().unwrap();
    assert!(error.contains("Tor stopped"), "{error}");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
}
