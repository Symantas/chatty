// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Reaching relays through Tor, so the relay never learns your IP address.
//!
//! For relays, it talks to the Tor already running on this
//! computer (the `tor` service, or Tor Browser) through its SOCKS5 port
//! (RFC 1928). The relay's *name* is handed to Tor, never looked up here, so
//! no DNS query leaves this computer either; a `.onion` relay can only be
//! reached this way.
//!
//! Each connection logs in to Tor with a fresh random username and password
//! (RFC 1929). Tor keeps connections with different credentials on different
//! circuits (`IsolateSOCKSAuth`, on by default), so two connections of yours
//! never share an exit or a path a relay could link them by.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Where the `tor` service listens. (Tor Browser listens on 9150.)
pub const DEFAULT_SOCKS: &str = "127.0.0.1:9050";

/// How long a connection through Tor may take: building a circuit to an
/// onion service often takes ten seconds or more.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

const VERSION: u8 = 5;
const USERNAME_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const AUTH_VERSION: u8 = 1;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

/// The `.onion` suffix: a name that exists only inside Tor.
const ONION: &str = ".onion";
/// A v3 onion name: 56 base32 characters (an ed25519 key, a checksum and a version).
const ONION_V3_LENGTH: usize = 56;

/// Whether `host` is a Tor onion service, which only Tor can reach.
///
/// A dot at the end is the same name to a DNS resolver, so it counts too: such
/// a name is refused ([`check_onion`]), never looked up outside Tor.
pub fn is_onion(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.len() > ONION.len() && host.ends_with(ONION)
}

/// Check that `host`, which ends in `.onion`, is a well-formed v3 onion name.
///
/// Version 2 names (16 characters) were switched off by Tor in 2021. The
/// checksum inside the name is left to Tor, which refuses a wrong one.
pub fn check_onion(host: &str) -> Result<(), String> {
    let label = host.strip_suffix(ONION).unwrap_or(host);
    let base32 = |c: u8| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c);
    if label.len() != ONION_V3_LENGTH || !label.bytes().all(base32) {
        return Err(format!("{host:?} is not a Tor onion address (56 letters a-z and digits 2-7, then .onion)"));
    }
    // 56 characters of 5 bits are exactly 35 bytes; the last byte is the
    // version, which must be 3: the low 3 bits of character 54, then all 5 of
    // character 55.
    let value = |c: u8| if c.is_ascii_lowercase() { c - b'a' } else { c - b'2' + 26 };
    let tail = label.as_bytes();
    let version = (value(tail[54]) & 0b111) << 5 | value(tail[55]);
    if version != 3 {
        return Err(format!("{host:?} is not a version 3 onion address"));
    }
    Ok(())
}

/// Whether `host` is this computer: such a connection never needs Tor.
pub fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Why Tor did not connect us.
#[derive(Debug)]
pub enum TorError {
    /// Tor itself could not be reached, or does not speak SOCKS5 as Tor does.
    Proxy(String),
    /// Tor answered, but could not reach the relay.
    Unreachable(String),
    /// Tor reached the relay's computer, which refused the connection.
    Refused,
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorError::Proxy(why) => write!(f, "cannot use Tor: {why}"),
            TorError::Unreachable(why) => write!(f, "Tor could not reach it: {why}"),
            TorError::Refused => f.write_str("Tor reached it, but the connection was refused"),
        }
    }
}

impl std::error::Error for TorError {}

/// Open a connection to `host:port` through the Tor SOCKS5 proxy at `proxy`.
pub async fn connect(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream, TorError> {
    let mut stream = TcpStream::connect(proxy).await.map_err(|e| {
        TorError::Proxy(format!("nothing answers at {proxy} ({e}). Is Tor running? (Start the tor service, or Tor Browser.)"))
    })?;
    let _ = stream.set_nodelay(true);
    let isolation = hex::encode(crate::crypto::random_bytes::<16>());
    negotiate(&mut stream, &isolation, host, port).await?;
    Ok(stream)
}

/// Check that a SOCKS5 proxy that takes a username and password (as Tor
/// does) answers at `proxy`, without connecting anywhere through it.
pub async fn probe(proxy: SocketAddr) -> Result<(), TorError> {
    let mut stream = TcpStream::connect(proxy).await.map_err(|e| TorError::Proxy(format!("nothing answers at {proxy} ({e})")))?;
    greet(&mut stream).await
}

/// The SOCKS5 conversation: greeting, credentials, then CONNECT.
pub async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, isolation: &str, host: &str, port: u16) -> Result<(), TorError> {
    let request = connect_request(host, port)?;
    greet(stream).await?;
    // RFC 1929: version, then the username and the password, each length-prefixed.
    let mut auth = vec![AUTH_VERSION, isolation.len() as u8];
    auth.extend_from_slice(isolation.as_bytes());
    auth.push(isolation.len() as u8);
    auth.extend_from_slice(isolation.as_bytes());
    stream.write_all(&auth).await.map_err(lost)?;
    let mut answer = [0u8; 2];
    stream.read_exact(&mut answer).await.map_err(lost)?;
    if answer != [AUTH_VERSION, 0] {
        return Err(TorError::Proxy("the proxy refused the login (is it Tor?)".into()));
    }
    stream.write_all(&request).await.map_err(lost)?;
    read_reply(stream).await
}

/// RFC 1928 section 3: offer username/password, the only method Chatty uses.
async fn greet<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<(), TorError> {
    stream.write_all(&[VERSION, 1, USERNAME_PASSWORD]).await.map_err(lost)?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.map_err(lost)?;
    match choice {
        [VERSION, USERNAME_PASSWORD] => Ok(()),
        [VERSION, NO_ACCEPTABLE_METHOD] => Err(TorError::Proxy("the proxy does not take a username and password (is it Tor?)".into())),
        _ => Err(TorError::Proxy("the proxy does not speak SOCKS5 (is it Tor?)".into())),
    }
}

/// RFC 1928 section 4. A name goes to Tor as a name (never resolved here),
/// an address as an address.
fn connect_request(host: &str, port: u16) -> Result<Vec<u8>, TorError> {
    let mut out = vec![VERSION, CONNECT, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            if name.is_empty() || name.len() > 255 {
                return Err(TorError::Unreachable(format!("{host:?} is not a name Tor can look up")));
            }
            out.push(DOMAIN);
            out.push(name.len() as u8);
            out.extend_from_slice(name);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Read the answer to CONNECT, strictly: version, status, a zero, then the
/// bound address (whose value Chatty does not need) in one of the three forms.
pub async fn read_reply<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(), TorError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(lost)?;
    let [version, status, reserved, kind] = head;
    if version != VERSION || reserved != 0 {
        return Err(TorError::Proxy("the proxy's answer is not SOCKS5 (is it Tor?)".into()));
    }
    if status != 0 {
        return Err(failure(status));
    }
    let address = match kind {
        IPV4 => 4,
        IPV6 => 16,
        DOMAIN => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await.map_err(lost)?;
            usize::from(length[0])
        }
        _ => return Err(TorError::Proxy("the proxy's answer is not SOCKS5 (is it Tor?)".into())),
    };
    let mut rest = vec![0u8; address + 2]; // the address, then the port
    stream.read_exact(&mut rest).await.map_err(lost)?;
    Ok(())
}

/// What a SOCKS5 status means, with Tor's own codes for onion services
/// (sent when its SocksPort has `ExtendedErrors`).
fn failure(status: u8) -> TorError {
    let why = match status {
        5 => return TorError::Refused,
        1 => "Tor could not make the connection",
        2 => "Tor's rules do not allow this connection",
        3 => "the network is unreachable",
        4 => "the relay's computer is unreachable",
        6 => "it took too long",
        7 | 8 => "this Tor does not support the request",
        0xf0 => "the onion service is not online (or the address is wrong)",
        0xf1 => "the onion service's descriptor is invalid",
        0xf2 => "the onion service could not be introduced to",
        0xf3 => "the onion service did not meet us",
        0xf4 | 0xf5 => "the onion service needs client authorization",
        0xf6 => "the onion address is invalid (mistyped?)",
        0xf7 => "the onion service took too long to answer",
        _ => "unknown error",
    };
    TorError::Unreachable(why.into())
}

fn lost(e: io::Error) -> TorError {
    TorError::Proxy(format!("the connection to Tor broke off ({e})"))
}

// --- an onion service, for a relay ---------------------------------------------------

/// How long Tor may take to load (or make) the onion service's keys.
const ONION_START_TIMEOUT: Duration = Duration::from_secs(30);
/// Lines of Tor's output kept, to explain a failure.
const TOR_OUTPUT_KEPT: usize = 30;

/// A relay's onion service, run by a `tor` of Chatty's own.
///
/// It needs no administrator rights and leaves the system's Tor alone: its
/// own settings, its data in `tor/` and the service's keys in `onion/` (both
/// private, in the relay's directory). The keys stay, so the `.onion` address
/// does too. That Tor ends with this value, and also if Chatty dies (Tor
/// watches its process).
///
/// Tor sends each connection on to `127.0.0.1:local_port` with a PROXY header
/// naming its circuit, and lets one circuit open only a few connections at a
/// time; the relay counts its limits per circuit ([`crate::server::RelayServer::accept_from_tor`]).
pub struct OnionService {
    child: std::process::Child,
    stopping: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// `….onion`: friends reach the relay there.
    pub address: String,
    /// This Tor's SOCKS5 port, if asked for: for reaching other onion services
    /// with the same Tor (relay-free mode needs no other).
    pub socks: Option<SocketAddr>,
}

impl OnionService {
    /// Start Tor and wait (blocking, up to 30 seconds) until the service is set up.
    /// Friends can reach it once Tor is connected and has published it (a minute or so).
    /// With `socks`, this Tor also opens a SOCKS5 port, on 127.0.0.1, on a port it picks.
    pub fn start(
        relay_dir: &std::path::Path,
        virtual_port: u16,
        local_port: u16,
        socks: bool,
        log: crate::logging::Log,
    ) -> Result<OnionService, String> {
        let (onion_dir, data_dir) = (relay_dir.join("onion"), relay_dir.join("tor"));
        for dir in [&onion_dir, &data_dir] {
            crate::keystore::make_private_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        // Proof of work against floods of introductions needs Tor 0.4.8 (built with
        // it); without it, Tor's older defence alone.
        match Self::try_start(&onion_dir, &data_dir, virtual_port, local_port, socks, true, log.clone()) {
            Err(why) if why.contains("PoW") => Self::try_start(&onion_dir, &data_dir, virtual_port, local_port, socks, false, log),
            result => result,
        }
    }

    fn try_start(
        onion_dir: &std::path::Path,
        data_dir: &std::path::Path,
        virtual_port: u16,
        local_port: u16,
        socks: bool,
        proof_of_work: bool,
        log: crate::logging::Log,
    ) -> Result<OnionService, String> {
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        const MISSING: &str = "Tor is not installed: 'chatty direct on' in a terminal can get it for you. Or install it (the 'tor' \
             package on Linux; on Windows, the Tor Expert Bundle), or set CHATTY_TOR to the tor program";
        let program = crate::tor_bundle::find().ok_or(MISSING)?;
        let mut command = Command::new(&program.path);
        if let (Some(libraries), true) = (&program.libraries, cfg!(all(unix, not(target_os = "macos")))) {
            command.env("LD_LIBRARY_PATH", libraries); // Chatty's own Tor brings them along
        }
        // Settings of its own only: never the system's torrc (whose SocksPort
        // the system's Tor already uses).
        command.arg("--ignore-missing-torrc").arg("-f").arg(data_dir.join("torrc"));
        command.arg("--defaults-torrc").arg(data_dir.join("torrc-defaults"));
        // A port Tor picks itself (no race with other programs for a free one), and
        // says in its log. Connections with different SOCKS credentials get
        // circuits of their own (IsolateSOCKSAuth, on by default).
        command.args(["--SocksPort", if socks { "127.0.0.1:auto" } else { "0" }, "--Log", "notice stdout"]);
        command.arg("--DataDirectory").arg(data_dir);
        command.arg("--HiddenServiceDir").arg(onion_dir);
        command.arg("--HiddenServicePort").arg(format!("{virtual_port} 127.0.0.1:{local_port}"));
        command.args(["--HiddenServiceExportCircuitID", "haproxy"]);
        // A few connections per circuit, else Tor closes the circuit: a stranger
        // must build new circuits, which costs real work, to open more.
        command.args(["--HiddenServiceMaxStreams", "16", "--HiddenServiceMaxStreamsCloseCircuit", "1"]);
        command.args(["--HiddenServiceEnableIntroDoSDefense", "1"]);
        if proof_of_work {
            command.args(["--HiddenServicePoWDefensesEnabled", "1"]);
        }
        command.arg("--__OwningControllerProcess").arg(std::process::id().to_string());
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => MISSING.to_owned(),
            _ => format!("cannot start tor: {e}"),
        })?;

        let output = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let started = Arc::new(AtomicBool::new(false));
        let stopping = Arc::new(AtomicBool::new(false));
        let socks_port = Arc::new(Mutex::new(None));
        for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as _)]
            .into_iter()
            .flatten()
        {
            let (output, started, stopping, log) = (output.clone(), started.clone(), stopping.clone(), log.clone());
            let socks_port = socks_port.clone();
            std::thread::spawn(move || {
                for line in io::BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    let line = crate::protocol::printable(&line, 300);
                    if let Some(address) = socks_listener(&line) {
                        socks_port.lock().unwrap().get_or_insert(address);
                    }
                    if line.contains("Bootstrapped") {
                        started.store(true, Ordering::SeqCst);
                    }
                    if line.contains("Bootstrapped 100%") {
                        log(
                            crate::logging::Level::Info,
                            "Tor is connected: friends can reach your relay once the onion service is published (a minute or so)",
                        );
                    } else if line.contains("[warn]") || line.contains("[err]") {
                        log(crate::logging::Level::Debug, &format!("tor: {line}"));
                    }
                    let mut kept = output.lock().unwrap();
                    if kept.len() >= TOR_OUTPUT_KEPT {
                        kept.pop_front();
                    }
                    kept.push_back(line);
                }
                // Both streams end when Tor does.
                if started.load(Ordering::SeqCst) && !stopping.swap(true, Ordering::SeqCst) {
                    log(crate::logging::Level::Warning, "Tor stopped: friends cannot reach your relay through it until you restart Chatty");
                }
            });
        }

        let hostname = onion_dir.join("hostname");
        let deadline = std::time::Instant::now() + ONION_START_TIMEOUT;
        loop {
            // The keys are loaded and Tor took its settings (it started bootstrapping),
            // and opened its SOCKS port, if asked to.
            let socks_address = *socks_port.lock().unwrap();
            if started.load(Ordering::SeqCst) && (!socks || socks_address.is_some()) {
                if let Ok(text) = std::fs::read_to_string(&hostname) {
                    let address = text.trim().to_owned();
                    check_onion(&address).map_err(|e| format!("Tor wrote an unexpected onion address: {e}"))?;
                    return Ok(OnionService { child, stopping, address, socks: socks_address });
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                stopping.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100)); // the last lines
                let said: Vec<String> =
                    output.lock().unwrap().iter().filter(|l| l.contains("[warn]") || l.contains("[err]")).cloned().collect();
                let said = if said.is_empty() { "it said nothing".to_owned() } else { said.join("\n") };
                return Err(format!("tor stopped ({status}) before the onion service was set up:\n{said}"));
            }
            if std::time::Instant::now() >= deadline {
                stopping.store(true, Ordering::SeqCst);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("tor did not set up the onion service within {} seconds", ONION_START_TIMEOUT.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The SOCKS port in Tor's line `... Opened Socks listener connection (ready) on 127.0.0.1:PORT`.
/// Only one on this computer counts.
fn socks_listener(line: &str) -> Option<SocketAddr> {
    const OPENED: &str = "Opened Socks listener connection (ready) on ";
    let (_, address) = line.split_once(OPENED)?;
    let address: SocketAddr = address.trim().parse().ok()?;
    (address.ip().is_loopback() && address.port() != 0).then_some(address)
}

impl Drop for OnionService {
    fn drop(&mut self) {
        self.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION_EXAMPLE: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    #[test]
    fn onion_names() {
        assert!(is_onion(ONION_EXAMPLE));
        assert!(!is_onion(".onion"));
        // the same name to a resolver: known for what it is, and refused
        let dotted = format!("{ONION_EXAMPLE}.");
        assert!(is_onion(&dotted) && check_onion(&dotted).is_err());
        assert!(!is_onion("relay.example.org"));
        assert_eq!(check_onion(ONION_EXAMPLE), Ok(()));
        // a version 2 name, a wrong letter, a wrong length, a wrong version
        assert!(check_onion("expyuzz4wqqyqhjn.onion").is_err());
        assert!(check_onion(&ONION_EXAMPLE.replace('2', "1")).is_err());
        assert!(check_onion(&ONION_EXAMPLE.replacen('2', "", 1)).is_err());
        assert!(check_onion(&ONION_EXAMPLE.replace("53wid", "53wia")).is_err());
    }

    #[test]
    fn the_socks_port_is_read_from_tors_log() {
        let line = "Dec 18 12:11:10.107 [notice] Opened Socks listener connection (ready) on 127.0.0.1:40473";
        assert_eq!(socks_listener(line), Some("127.0.0.1:40473".parse().unwrap()));
        assert_eq!(socks_listener("[notice] Opening Socks listener on 127.0.0.1:0"), None);
        assert_eq!(socks_listener("[notice] Opened Socks listener connection (ready) on 0.0.0.0:9050"), None);
        assert_eq!(socks_listener("[notice] Opened Socks listener connection (ready) on 10.0.0.1:9050"), None);
        assert_eq!(socks_listener("[notice] Opened Socks listener connection (ready) on 127.0.0.1:0"), None);
        assert_eq!(socks_listener("[notice] Socks listener listening on port 40473."), None);
    }

    #[test]
    fn loopback() {
        assert!(is_loopback("127.0.0.1") && is_loopback("::1") && is_loopback("localhost") && is_loopback("127.1.2.3"));
        assert!(!is_loopback("10.0.0.1") && !is_loopback("relay.example.org"));
    }

    #[test]
    fn names_go_to_tor_unresolved() {
        let request = connect_request("relay.example.org", 7878).unwrap();
        assert_eq!(&request[..5], &[5, 1, 0, DOMAIN, 17]);
        assert_eq!(&request[5..22], b"relay.example.org");
        assert_eq!(&request[22..], &7878u16.to_be_bytes());
        assert_eq!(connect_request("1.2.3.4", 1).unwrap(), [5, 1, 0, IPV4, 1, 2, 3, 4, 0, 1]);
        assert_eq!(connect_request("::1", 1).unwrap()[3], IPV6);
        assert!(connect_request(&"a".repeat(256), 1).is_err());
    }

    fn reply(bytes: &[u8]) -> Result<(), TorError> {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(read_reply(&mut &bytes[..]))
    }

    #[test]
    fn replies_are_read_strictly() {
        assert!(reply(&[5, 0, 0, IPV4, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(reply(&[5, 0, 0, IPV6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(reply(&[5, 0, 0, DOMAIN, 1, b'a', 0, 0]).is_ok());
        assert!(matches!(reply(&[5, 5, 0, IPV4, 0, 0, 0, 0, 0, 0]), Err(TorError::Refused)));
        assert!(matches!(reply(&[5, 0xf0, 0, IPV4, 0, 0, 0, 0, 0, 0]), Err(TorError::Unreachable(_))));
        for bad in [&[4, 0, 0, IPV4][..], &[5, 0, 1, IPV4], &[5, 0, 0, 9], &[5, 0, 0, IPV4, 0], &[]] {
            assert!(matches!(reply(bad), Err(TorError::Proxy(_))), "{bad:?}");
        }
    }
}
