// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Downloading a file over HTTPS: Tor, for `tor_bundle`, and the list of a release of Chatty.
//!
//! The server is checked by the system's certificate authorities, and is not
//! told that it is Chatty that asks. Redirects are not followed, but
//! for that list: from GitHub to its own servers for files. Through Tor
//! ([`Route::Tor`]) nothing else leaves this computer, not even the look-up of the
//! server's name. This blocks: call it from a blocking task.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The headers of an answer: never more bytes, or lines, than this.
use crate::tor::{Link, Place};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

/// How a download reaches its server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Through the Tor that takes connections here.
    Tor(Place),
    /// Straight there. The server, and whoever watches your network, see that you do: only for
    /// what you were asked about.
    Open,
}

/// Download `url`, a file of at most `max` bytes, over HTTPS by `route` and within
/// `timeout`. `progress` hears how much of it is here, in percent.
pub fn download(url: &str, route: Route, max: usize, timeout: Duration, progress: &dyn Fn(usize)) -> Result<Vec<u8>, String> {
    download_trusting(url, route, max, timeout, progress, crate::tls::system_config)
}

/// Download a small file of a release from GitHub, which leads to where it keeps those: once, and only there.
pub fn download_from_github(url: &str, max: usize, timeout: Duration) -> Result<Vec<u8>, String> {
    let get = |url: &str| answer(url, Route::Open, max, timeout, &|_| (), crate::tls::system_config);
    match get(url)? {
        Answer::File(file) => Ok(file),
        Answer::Elsewhere(place) if is_githubs(&place) => match get(&place)? {
            Answer::File(file) => Ok(file),
            Answer::Elsewhere(_) => Err("it leads from place to place".into()),
        },
        Answer::Elsewhere(_) => Err("it leads somewhere else than to GitHub".into()),
    }
}

/// Whether `url` is on GitHub's own servers for files.
fn is_githubs(url: &str) -> bool {
    request(url).is_ok_and(|(host, port, _)| host.ends_with(".githubusercontent.com") && port == 443)
}

enum Answer {
    File(Vec<u8>),
    /// A redirect, to this address.
    Elsewhere(String),
}

/// As `download`, with the certificate checked by `trust` (the system's authorities, but for tests).
fn download_trusting(
    url: &str,
    route: Route,
    max: usize,
    timeout: Duration,
    progress: &dyn Fn(usize),
    trust: impl FnOnce() -> Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, String> {
    match answer(url, route, max, timeout, progress, trust)? {
        Answer::File(file) => Ok(file),
        Answer::Elsewhere(_) => Err("it leads somewhere else".into()),
    }
}

fn answer(
    url: &str,
    route: Route,
    max: usize,
    timeout: Duration,
    progress: &dyn Fn(usize),
    trust: impl FnOnce() -> Arc<rustls::ClientConfig>,
) -> Result<Answer, String> {
    let deadline = Instant::now() + timeout;
    let (host, port, request) = request(url)?;
    let link = match route {
        Route::Tor(socks) => connect_through(&socks, &host, port, deadline)?,
        Route::Open => Box::new(connect(&host, port, deadline)?),
    };
    let name = rustls::pki_types::ServerName::try_from(host).map_err(|_| "invalid host name".to_owned())?;
    let connection = rustls::ClientConnection::new(trust(), name).map_err(|e| e.to_string())?;
    let mut stream = rustls::StreamOwned::new(connection, Timed { link, deadline });
    let failed = |e: std::io::Error| e.to_string();
    stream.write_all(&request).and_then(|()| stream.flush()).map_err(failed)?;
    let (head, mut file) = read_head(&mut stream)?;
    let (status, length) = parse_head(&head)?;
    if let (301 | 302 | 303 | 307 | 308, Some(place)) = (status, location(&head)) {
        return Ok(Answer::Elsewhere(place));
    }
    if status != 200 {
        return Err(format!("status {status}"));
    }
    let length = length.ok_or("the answer does not say how long the file is")?;
    if length > max {
        return Err("the file is too large".to_owned());
    }
    file.truncate(length);
    let (mut part, mut shown) = (vec![0; 64 * 1024], 101);
    while file.len() < length {
        let want = part.len().min(length - file.len());
        match stream.read(&mut part[..want]).map_err(failed)? {
            0 => return Err("the download broke off".to_owned()),
            n => file.extend_from_slice(&part[..n]),
        }
        let percent = file.len() * 100 / length;
        if percent != shown {
            shown = percent;
            progress(percent);
        }
    }
    Ok(Answer::File(file))
}

/// The host, the port and the request for `url`: a plain `https://host/path`, with nothing in it that would break out of its line.
fn request(url: &str) -> Result<(String, u16, Vec<u8>), String> {
    let rest = url.strip_prefix("https://").ok_or("files are only downloaded over HTTPS")?;
    let (place, path) = rest.split_once('/').ok_or("not a web address")?;
    let (host, port) = match place.split_once(':') {
        Some((host, port)) => (host, port.parse().map_err(|_| "not a web address")?),
        None => (place, 443),
    };
    let plain = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b));
    if !plain || !path.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("not a web address".into());
    }
    let head = format!("GET /{path} HTTP/1.1\r\nHost: {place}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    Ok((host.to_owned(), port, head.into_bytes()))
}

/// A connection to `host:port` through the Tor at `socks`, before `deadline`. Tor looks the name up.
fn connect_through(socks: &Place, host: &str, port: u16, deadline: Instant) -> Result<Box<dyn Timeouts>, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let connecting = tokio::time::timeout(left, crate::tor::connect(socks, host, port)).await;
        let link = connecting.map_err(|_| "timed out".to_owned())?.map_err(|e| e.to_string())?;
        blocking(link).map_err(|e| e.to_string())
    })
}

fn blocking(link: Link) -> std::io::Result<Box<dyn Timeouts>> {
    Ok(match link {
        Link::Port(stream) => {
            let stream = stream.into_std()?;
            stream.set_nonblocking(false)?;
            Box::new(stream)
        }
        #[cfg(windows)]
        Link::Pipe(_) => return Err(std::io::ErrorKind::Unsupported.into()), // (it goes to Tor itself)
        #[cfg(unix)]
        Link::Socket(stream) => {
            let stream = stream.into_std()?;
            stream.set_nonblocking(false)?;
            Box::new(stream)
        }
    })
}

/// A connection whose reads and writes can be told how long they may take.
trait Timeouts: Read + Write {
    fn set_timeouts(&self, time: Duration) -> std::io::Result<()>;
}

impl Timeouts for TcpStream {
    fn set_timeouts(&self, time: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(time)).and_then(|()| self.set_write_timeout(Some(time)))
    }
}

#[cfg(unix)]
impl Timeouts for std::os::unix::net::UnixStream {
    fn set_timeouts(&self, time: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(time)).and_then(|()| self.set_write_timeout(Some(time)))
    }
}

/// A TCP connection to `host:port` before `deadline`, trying each of its addresses.
fn connect(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    let mut last = format!("{host} has no address");
    for address in resolve(host, port, deadline)? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out".to_owned());
        }
        match TcpStream::connect_timeout(&address, left) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// The addresses of `host`, looked up before `deadline` (the system's lookup
/// has no timeout of its own, so it runs on a thread we stop waiting for).
fn resolve(host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (send, receive) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::spawn(move || {
        let _ = send.send((name.as_str(), port).to_socket_addrs().map(|a| a.take(8).collect::<Vec<_>>()));
    });
    match receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(e)) => Err(format!("cannot find {host}: {e}")),
        Err(_) => Err(format!("cannot find {host}: timed out")),
    }
}

/// A connection whose every read and write must finish before one deadline.
struct Timed {
    link: Box<dyn Timeouts>,
    deadline: Instant,
}

impl Timed {
    fn time_left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"));
        }
        Ok(left)
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.link.set_timeouts(self.time_left()?)?;
        self.link.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.link.set_timeouts(self.time_left()?)?;
        self.link.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.link.flush()
    }
}

/// The status, and how long the file is if it says so, from the status line and headers.
fn parse_head(head: &str) -> Result<(u16, Option<usize>), String> {
    let invalid = || "the answer is not valid HTTP".to_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let status: u16 = code.parse().map_err(|_| invalid())?;
    let mut length = None;
    for (count, line) in lines.filter(|l| !l.is_empty()).enumerate() {
        if count >= MAX_HEADERS {
            return Err("the answer has too many headers".into());
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("the answer's encoding is not supported".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || value.len() > 12 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            length = Some(value.parse().map_err(|_| invalid())?);
        }
    }
    Ok((status, length))
}

/// Where a redirect leads.
fn location(head: &str) -> Option<String> {
    let mut named = head.split("\r\n").skip(1).filter_map(|line| line.split_once(':'));
    named.find(|(name, _)| name.eq_ignore_ascii_case("location")).map(|(_, value)| value.trim().to_owned())
}

/// The status line and headers, up to the blank line after them, and what came of the file with them.
fn read_head(stream: &mut impl Read) -> Result<(String, Vec<u8>), String> {
    let mut buffer = Vec::new();
    let mut part = [0u8; 8192];
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let file = buffer.split_off(end + 4);
            buffer.truncate(end);
            return Ok((buffer.iter().map(|&b| b as char).collect(), file)); // latin-1
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err("the answer's headers are too large".into());
        }
        match stream.read(&mut part) {
            Ok(0) => return Err("the answer ended early".into()),
            Ok(n) => buffer.extend_from_slice(&part[..n]),
            Err(e) => return Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// An HTTPS server on localhost with a certificate of its own; returns its URL and that certificate.
    fn https_server(answer: &'static [u8]) -> (String, rustls::pki_types::CertificateDer<'static>, tempfile::TempDir) {
        use rustls::pki_types::pem::PemObject;
        let dir = tempfile::tempdir().unwrap();
        // Not a relay's: those do not say where they are, and a website's must.
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let made = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "files.chatty-test.invalid".to_owned()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let (cert, key) = (dir.path().join("web.crt"), dir.path().join("web.key"));
        std::fs::write(&cert, made.pem()).unwrap();
        std::fs::write(&key, pair.serialize_pem()).unwrap();
        let config = crate::tls::server_config(&cert, &key).unwrap();
        let der = rustls::pki_types::CertificateDer::pem_file_iter(&cert).unwrap().next().unwrap().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let Ok(connection) = rustls::ServerConnection::new(config.clone()) else { continue };
                let mut tls = rustls::StreamOwned::new(connection, stream);
                let mut request = [0u8; 4096];
                if tls.read(&mut request).is_ok() {
                    let _ = tls.write_all(answer);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            }
        });
        (format!("https://127.0.0.1:{port}/"), der, dir)
    }

    fn trusting(cert: &rustls::pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }

    #[test]
    fn a_download_is_whole_or_refused() {
        let time = Duration::from_secs(2);
        let get = |answer: &'static [u8], max| {
            let (url, cert, _dir) = https_server(answer);
            let shown = std::cell::Cell::new(0);
            let file = download_trusting(&url, Route::Open, max, time, &|percent| shown.set(percent), || trusting(&cert));
            file.map(|file| (file, shown.get())).map_err(|e| e.to_string())
        };
        let (file, _) = get(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x00\xff", 4).unwrap();
        assert_eq!(file, b"\x1f\x8b\x00\xff");
        for (answer, why) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345".as_slice(), "too large"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n12", "broke off"),
            (b"HTTP/1.1 200 OK\r\n\r\n1234", "how long"),
            (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "404"),
            (b"HTTP/1.1 302 Found\r\nLocation: https://a.org/x\r\nContent-Length: 0\r\n\r\n", "somewhere else"),
        ] {
            let error = get(answer, 4).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        let long: &'static [u8] = Vec::leak([b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n".as_slice(), &[7; 300_000]].concat());
        assert_eq!(get(long, 300_000).unwrap(), (vec![7; 300_000], 100));

        let (url, _cert, _dir) = https_server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1");
        assert!(download(&url, Route::Open, 4, time, &|_| ()).unwrap_err().contains("certificate"));
        assert!(download(&url.replace("https", "http"), Route::Open, 4, time, &|_| ()).unwrap_err().contains("HTTPS"));
    }

    /// A stand-in for Tor's SOCKS port, which takes one connection and leads it to `port` here.
    /// Gives the name it was asked for.
    fn socks_to(port: u16) -> (SocketAddr, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let asked = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let take = |client: &mut TcpStream, count: usize| {
                let mut part = vec![0; count];
                client.read_exact(&mut part).unwrap();
                part
            };
            assert_eq!(take(&mut client, 3), [5, 1, 2]);
            client.write_all(&[5, 2]).unwrap();
            assert_eq!(take(&mut client, 1), [1]);
            for _ in ["username", "password"] {
                let length = take(&mut client, 1)[0];
                take(&mut client, length.into());
            }
            client.write_all(&[1, 0]).unwrap();
            let head = take(&mut client, 5);
            assert_eq!(head[..4], [5, 1, 0, 3], "a name, never an address looked up outside Tor");
            let name = take(&mut client, head[4].into());
            take(&mut client, 2);
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut server = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let (mut from, mut to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from, &mut to));
            let _ = std::io::copy(&mut server, &mut client);
            String::from_utf8(name).unwrap()
        });
        (address, asked)
    }

    #[test]
    fn through_tor_the_name_is_looked_up_by_tor() {
        let (url, cert, _dir) = https_server(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfile");
        let port = url.trim_end_matches('/').rsplit(':').next().unwrap().parse().unwrap();
        let time = Duration::from_secs(5);
        let (socks, asked) = socks_to(port);
        let got = download_trusting("https://files.chatty-test.invalid/x", Route::Tor(socks.into()), 4, time, &|_| (), || trusting(&cert));
        assert_eq!(got.unwrap(), b"file");
        assert_eq!(asked.join().unwrap(), "files.chatty-test.invalid");
        // Where no Tor answers, or it is not on this computer, there is no other way.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        for socks in [gone, "192.0.2.1:9050".parse().unwrap()] {
            let error = download(&url, Route::Tor(socks.into()), 4, time, &|_| ()).unwrap_err();
            assert!(error.contains("cannot use Tor"), "{error}");
        }
    }

    #[test]
    fn only_a_plain_https_address_is_asked() {
        let (host, port, head) = request("https://dist.torproject.org/a/b.tar.gz").unwrap();
        assert_eq!((host.as_str(), port), ("dist.torproject.org", 443));
        assert!(head.starts_with(b"GET /a/b.tar.gz HTTP/1.1\r\nHost: dist.torproject.org\r\n"));
        for bad in ["http://a.org/x", "https://a.org", "https:///x", "https://me@a.org/x", "https://a.org/x\r\nY: z", "https://a.org:x/"] {
            assert!(request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn github_leads_only_to_its_own_servers() {
        let head = "HTTP/1.1 302 Found\r\nServer: x\r\nlocation: https://release-assets.githubusercontent.com/a?b=c%2F";
        let place = location(head).unwrap();
        assert!(is_githubs(&place), "{place}");
        for other in [
            "https://githubusercontent.com.a.org/x",
            "https://a.org/.githubusercontent.com/x",
            "https://agithubusercontent.com/x",
            "http://x.githubusercontent.com/x",
            "https://x.githubusercontent.com:444/x",
            "https://a.org\\@x.githubusercontent.com/x",
            "",
        ] {
            assert!(!is_githubs(other), "{other}");
        }
        assert_eq!(location("HTTP/1.1 302 Found\r\nServer: x"), None);
    }

    #[test]
    fn an_answer_that_is_not_plain_http_is_refused() {
        assert_eq!(parse_head("HTTP/1.1 200 OK\r\nContent-Length: 5"), Ok((200, Some(5))));
        assert_eq!(parse_head("HTTP/1.1 200 OK"), Ok((200, None)));
        for bad in ["", "HTTP/2 200 OK", "HTTP/1.1 20 OK", "HTTP/1.1 200 OK\r\nno colon", "HTTP/1.1 200 OK\r\nContent-Length: -1"] {
            assert!(parse_head(bad).is_err(), "{bad:?}");
        }
        assert!(parse_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked").is_err());
        assert!(parse_head(&format!("HTTP/1.1 200 OK{}", "\r\na: b".repeat(MAX_HEADERS + 1))).is_err());
        assert!(read_head(&mut &vec![b'a'; MAX_HEADER_BYTES * 2][..]).is_err());
    }
}
