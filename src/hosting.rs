// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Finding the address friends use to reach a relay on this computer.
//!
//! A relay at home sits behind a router: friends on the internet dial the
//! router's *public* address, and the router must forward the relay's port to
//! this computer's *local* address. `find_address` works both out:
//!
//! 1. The local address: the one this computer uses to reach the internet
//!    (asked of the operating system; nothing is sent).
//! 2. The router, asked with UPnP (the protocol home routers use to let
//!    programs open a port): its public address, and a port forwarding for the
//!    relay. Nothing leaves your network for this.
//! 3. A public "what is my IP" service over HTTPS, always: to check the
//!    router's answer, or instead of it when the router does not answer (UPnP
//!    is off on many routers) or its address is not a public one (your
//!    provider shares one among many customers, or there is a second router
//!    in between). It sees your address, as any website does, and nothing
//!    else. Without UPnP the port must be forwarded by hand.
//!
//! Whatever a router or service answers is checked (it must be a valid public
//! address) before it is used. Only the router this computer uses may answer
//! (see `RouterCheck`), it may only point us at itself, and what it says is
//! checked against the web service's answer (`Address::confirmed`). A port
//! forwarding ends by itself unless renewed (`LEASE`), and `close_port` removes
//! it when the relay stops. Neither the router nor a web service is told that
//! it is Chatty that asks. Everything here blocks: call it from a blocking task.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::protocol::printable;

pub const SSDP_ADDRESS: &str = "239.255.255.250:1900";
const SEARCH_TARGETS: [&str; 2] =
    ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"];
const SERVICES: [&str; 2] = ["urn:schemas-upnp-org:service:WANIPConnection:", "urn:schemas-upnp-org:service:WANPPPConnection:"];
/// IPv4: what routers forward.
pub const WEB_SERVICES: [&str; 2] = ["https://api.ipify.org", "https://ipv4.icanhazip.com"];
/// A router's or service's answer is small; never read more.
const MAX_RESPONSE: u64 = 64 * 1024;
/// How long a port forwarding is asked for (seconds): renewed at half time
/// while the relay runs, so it ends soon after the relay stops, whatever happens.
pub const LEASE: u32 = 900;
/// Router candidates tried at most: on a home network only one should answer.
const MAX_CANDIDATES: usize = 4;
/// How long to wait for a fetch from one router candidate, at most.
const PER_ROUTER: Duration = Duration::from_secs(2);

/// How deep a router's XML may be nested. A real one needs about ten levels;
/// enough of them exhaust the stack of a parser that calls itself for each, as
/// roxmltree did before 0.21.2.
const MAX_NESTING: usize = 32;

/// The router did not do what was asked; the message says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpError(pub String, Answer);

/// What came back from a router that did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Nothing, or no clear yes or no: it may have done it all the same.
    None,
    /// No.
    Refused,
    /// There is no such port forwarding.
    NotForwarded,
}

/// The UPnP error code of `Answer::NotForwarded` (NoSuchEntryInArray).
const NO_SUCH_ENTRY: &str = "714";

impl fmt::Display for UpnpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpnpError {}

/// Where friends reach a relay on this computer, and what to tell its operator.
#[derive(Clone, Debug, Default)]
pub struct Address {
    /// The address friends dial.
    pub public: Option<String>,
    /// This computer's address in its own network.
    pub local: Option<String>,
    /// The router forwards the port here (UPnP did it).
    pub forwarded: bool,
    /// Seconds the forwarding lasts, if not for good: renew it before then.
    pub lease: u32,
    /// The router that forwards it, or that may do so without having said it.
    pub gateway: Option<Gateway>,
    /// Whether `public` can be relied on: a web service told it over HTTPS
    /// (alone, or agreeing with the router). False when only the router (or
    /// whatever answered as the router) said it, when the two disagree, or
    /// when it is only the local address. A caller should not replace a
    /// saved address with one that is not confirmed without asking.
    pub confirmed: bool,
    /// The router's answer and the web service's, when they differ (`public` is then the web's).
    pub mismatch: Option<(String, String)>,
    pub notes: Vec<String>,
}

/// This computer's address on the network it reaches the internet through.
pub fn local_address() -> Option<String> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?; // a documentation address: no packet is sent
    let address = probe.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then(|| address.to_string())
}

/// Whether `address` is reachable from anywhere on the internet (not private, shared or reserved).
pub fn is_public(address: &str) -> bool {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_global_v4(ip),
        Ok(IpAddr::V6(ip)) => is_global_v6(ip),
        Err(_) => false,
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b)) // shared by providers (carrier-grade NAT)
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224) // multicast, reserved and broadcast
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    // Global unicast only, without documentation, 6to4 and other special ranges.
    (segments[0] & 0xe000) == 0x2000
        && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        && !(segments[0] == 0x2001 && segments[1] < 0x0200)
        && segments[0] != 0x2002
}

// --- UPnP ----------------------------------------------------------------------------

/// A router's UPnP port forwarding service (WANIPConnection or WANPPPConnection).
#[derive(Clone, Debug)]
pub struct Gateway {
    pub control_url: String,
    pub service: String,
    timeout: Duration,
    /// Shared by its clones: one may renew a forwarding while another ends it.
    forwarding: Arc<Mutex<Forwarding>>,
}

/// What a router has been asked for so far.
#[derive(Debug, Default)]
struct Forwarding {
    /// It took a forwarding with an end: never ask it for one without.
    ends: bool,
    /// The relay has stopped: a renewal still on its way must not open the port again.
    closed: bool,
}

impl Gateway {
    pub fn new(control_url: &str, service: &str, timeout: Duration) -> Gateway {
        Gateway { control_url: control_url.to_owned(), service: service.to_owned(), timeout, forwarding: Arc::default() }
    }

    /// Ask the local network for a router that speaks UPnP; None if none
    /// answers in time. Everything, searching and asking, ends by `timeout`.
    /// Only the router this computer uses may answer (see `RouterCheck`).
    pub fn discover(timeout: Duration, ssdp: &str) -> Option<Gateway> {
        let check = RouterCheck::of_this_computer();
        Gateway::discover_from(timeout, ssdp, &|ip| check.allows(ip))
    }

    /// As `discover`, taking answers only from senders `accept` allows.
    fn discover_from(timeout: Duration, ssdp: &str, accept: &dyn Fn(IpAddr) -> bool) -> Option<Gateway> {
        let deadline = Instant::now() + timeout;
        // Searching takes the first part; asking the candidates the rest.
        let candidates = search(Instant::now() + timeout * 2 / 5, ssdp, accept);
        for location in candidates {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Ok(Some(gateway)) = Gateway::from_description(&location, left.min(PER_ROUTER)) {
                return Some(gateway);
            }
        }
        None
    }

    fn from_description(location: &str, timeout: Duration) -> Result<Option<Gateway>, String> {
        let text = fetch(location, None, timeout, Reach::Lan).map_err(|e| e.to_string())?;
        let document = parse_xml(&text).ok_or("not valid XML")?;
        let base = document
            .descendants()
            .find(|n| n.tag_name().name() == "URLBase")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(location);
        let location = Link::parse(location).ok_or("not a web address")?;
        let base = Link::parse(base).ok_or("its base is not a web address")?;
        for service in document.descendants().filter(|n| n.tag_name().name() == "service") {
            let field = |name: &str| {
                service.children().find(|c| c.tag_name().name() == name).and_then(|c| c.text()).map(str::trim).unwrap_or("").to_owned()
            };
            let (kind, control) = (field("serviceType"), field("controlURL"));
            if !SERVICES.iter().any(|s| kind.starts_with(s)) || control.is_empty() {
                continue;
            }
            let Some(control) = base.join(&control) else { continue };
            if control.host != location.host {
                continue; // a router may only point at itself
            }
            return Ok(Some(Gateway::new(&control.to_string(), &kind, PER_ROUTER)));
            // each later request: its own time
        }
        Ok(None)
    }

    pub fn external_address(&self) -> Result<String, UpnpError> {
        let answer = self.call("GetExternalIPAddress", &[])?;
        answer
            .into_iter()
            .find(|(name, _)| name == "NewExternalIPAddress")
            .map(|(_, value)| value)
            .ok_or_else(|| UpnpError("the router's answer is not valid".into(), Answer::Refused))
    }

    /// Forward TCP `port` to `to`; returns how long it lasts (0: for good).
    ///
    /// Asks for `LEASE` (renew it at half time); only a router that refuses a
    /// forwarding with an end gets one for good, which only `close_port`
    /// removes. A router that did not answer, or that took one with an end
    /// before, is never asked for that: a hiccup must not leave a port open.
    pub fn forward(&self, port: u16, to: &str) -> Result<u32, UpnpError> {
        let mut forwarding = self.forwarding.lock().unwrap();
        if forwarding.closed {
            return Err(UpnpError("the relay has stopped".into(), Answer::Refused));
        }
        let mut error = None;
        for lease in [LEASE, 0] {
            // some routers only take one or the other
            let (port, lease_text) = (port.to_string(), lease.to_string());
            // Anyone on the network can list a router's forwardings: this name says no more than the rest of them.
            let description = format!("TCP {port}");
            let arguments = [
                ("NewRemoteHost", ""),
                ("NewExternalPort", port.as_str()),
                ("NewProtocol", "TCP"),
                ("NewInternalPort", port.as_str()),
                ("NewInternalClient", to),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", description.as_str()),
                ("NewLeaseDuration", lease_text.as_str()),
            ];
            match self.call("AddPortMapping", &arguments) {
                Ok(_) => {
                    forwarding.ends = lease != 0;
                    return Ok(lease);
                }
                Err(e) if forwarding.ends || e.1 == Answer::None => return Err(e),
                Err(e) => error = Some(e),
            }
        }
        Err(error.expect("tried"))
    }

    /// End the forwarding of TCP `port` to `to`, and every later renewal of it.
    /// One that is gone, or that now leads to another computer, is left alone;
    /// so is one the router never `confirmed`, unless it says that it leads here.
    fn close(&self, port: u16, to: &str, confirmed: bool) -> Result<(), UpnpError> {
        self.forwarding.lock().unwrap().closed = true; // waits for a renewal under way
        match self.forwarded_to(port) {
            Ok(Some(other)) if other.to_string() != to => return Ok(()),
            Err(UpnpError(_, Answer::NotForwarded)) => return Ok(()),
            Ok(None) | Err(_) if !confirmed => return Ok(()),
            _ => {} // ours, or the router does not say
        }
        match self.unforward(port) {
            Err(UpnpError(_, Answer::NotForwarded)) => Ok(()),
            result => result,
        }
    }

    /// The computer TCP `port` is forwarded to, if the router tells its address.
    fn forwarded_to(&self, port: u16) -> Result<Option<IpAddr>, UpnpError> {
        let port = port.to_string();
        let arguments = [("NewRemoteHost", ""), ("NewExternalPort", port.as_str()), ("NewProtocol", "TCP")];
        let answer = self.call("GetSpecificPortMappingEntry", &arguments)?;
        Ok(answer.into_iter().find(|(name, _)| name == "NewInternalClient").and_then(|(_, value)| value.parse().ok()))
    }

    /// Remove the forwarding of TCP `port` (made by `forward`), whoever it leads to.
    pub fn unforward(&self, port: u16) -> Result<(), UpnpError> {
        let port = port.to_string();
        let arguments = [("NewRemoteHost", ""), ("NewExternalPort", port.as_str()), ("NewProtocol", "TCP")];
        self.call("DeletePortMapping", &arguments).map(|_| ())
    }

    fn call(&self, action: &str, arguments: &[(&str, &str)]) -> Result<Vec<(String, String)>, UpnpError> {
        let args: String = arguments.iter().map(|(name, value)| format!("<{name}>{}</{name}>", escape(value))).collect();
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{}\">{args}</u:{action}></s:Body></s:Envelope>",
            escape(&self.service)
        );
        let soap_action = format!("\"{}#{action}\"", self.service);
        let headers = [("Content-Type", "text/xml; charset=\"utf-8\""), ("SOAPAction", soap_action.as_str())];
        let answer = match fetch(&self.control_url, Some((body.as_bytes(), &headers)), self.timeout, Reach::Lan) {
            Ok(answer) => answer,
            Err(FetchError::Status(code, body)) => {
                // a SOAP fault comes with status 500
                return Err(fault(&body).unwrap_or_else(|| UpnpError(format!("the router answered {code}"), Answer::Refused)));
            }
            Err(e) => return Err(UpnpError(format!("the router did not answer: {}", printable(&e.to_string(), 200)), Answer::None)),
        };
        let invalid = || UpnpError("the router's answer is not valid".into(), Answer::None);
        let document = parse_xml(&answer).ok_or_else(invalid)?;
        let response_tag = format!("{action}Response");
        let Some(response) = document.descendants().find(|n| n.tag_name().name() == response_tag) else {
            return Err(fault(&answer).unwrap_or_else(invalid));
        };
        Ok(response
            .children()
            .filter(|c| c.is_element())
            .map(|c| (c.tag_name().name().to_owned(), c.text().unwrap_or("").trim().to_owned()))
            .collect())
    }
}

/// Who may answer a UPnP search as the router.
///
/// Any device on the network can answer, and the first answer used to win:
/// a printer or a guest's laptop could pose as the router and feed us its own
/// "public address". Now:
///
/// * Where the system says which router it uses (Linux: the default route in
///   /proc/net/route), only that router may answer.
/// * Elsewhere (macOS, Windows: no portable way to ask), the answer must come
///   from a private or link-local address in this computer's /24, which home
///   networks use. A device on the same network can still pose as the router
///   there; what it says is cross-checked by `find_address` (see `Address::confirmed`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouterCheck {
    pub gateway: Option<Ipv4Addr>,
    pub local: Option<Ipv4Addr>,
}

impl RouterCheck {
    pub fn of_this_computer() -> RouterCheck {
        let local = local_address().and_then(|a| a.parse().ok());
        RouterCheck { gateway: default_gateway(), local }
    }

    pub fn allows(&self, sender: IpAddr) -> bool {
        let IpAddr::V4(sender) = sender else { return false };
        if let Some(gateway) = self.gateway {
            return sender == gateway;
        }
        let [a, b, ..] = sender.octets();
        let private = a == 10 || (a == 172 && (16..32).contains(&b)) || (a == 192 && b == 168) || (a == 169 && b == 254);
        let nearby = self.local.is_none_or(|local| local.octets()[..3] == sender.octets()[..3]);
        private && nearby
    }
}

/// The router this computer sends internet traffic to, where the system tells (Linux).
fn default_gateway() -> Option<Ipv4Addr> {
    parse_default_gateway(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// The default route's gateway in the text of /proc/net/route: columns are
/// interface, destination, gateway, flags...; addresses in hex, as the kernel
/// keeps them (network byte order read as a native number).
fn parse_default_gateway(table: &str) -> Option<Ipv4Addr> {
    const UP_AND_GATEWAY: u32 = 0x1 | 0x2;
    table.lines().skip(1).find_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let (destination, gateway, flags) = (columns.get(1)?, columns.get(2)?, columns.get(3)?);
        let flags = u32::from_str_radix(flags, 16).ok()?;
        if *destination != "00000000" || flags & UP_AND_GATEWAY != UP_AND_GATEWAY {
            return None;
        }
        let gateway = u32::from_str_radix(gateway, 16).ok()?;
        Some(Ipv4Addr::from(gateway.to_ne_bytes())).filter(|ip| !ip.is_unspecified())
    })
}

/// The description URLs of the routers that answer a UPnP search before
/// `until`, in the order they answered: at most MAX_CANDIDATES, one per
/// sender, each from a sender `accept` allows and pointing at that sender.
fn search(until: Instant, ssdp: &str, accept: &dyn Fn(IpAddr) -> bool) -> Vec<String> {
    let mut locations = Vec::new();
    let mut senders = Vec::new();
    let _ = (|| -> std::io::Result<()> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_multicast_ttl_v4(2)?;
        for target in SEARCH_TARGETS {
            let request = format!("M-SEARCH * HTTP/1.1\r\nHOST: {ssdp}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {target}\r\n\r\n");
            socket.send_to(request.as_bytes(), ssdp)?;
        }
        let mut buffer = [0u8; 4096];
        while locations.len() < MAX_CANDIDATES {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            socket.set_read_timeout(Some(left))?;
            let (size, sender): (usize, SocketAddr) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(_) => return Ok(()), // timed out
            };
            let sender = sender.ip().to_canonical();
            if senders.contains(&sender) || !accept(sender) {
                continue;
            }
            // Only a router's own address: whatever answers must not send us elsewhere.
            if let Some(location) = header(&buffer[..size], "location").filter(|l| points_at(l, &sender)) {
                senders.push(sender);
                locations.push(location);
            }
        }
        Ok(())
    })(); // no network, or no multicast: no router found
    locations
}

fn header(response: &[u8], name: &str) -> Option<String> {
    let text: String = response.iter().map(|&b| b as char).collect(); // latin-1
    text.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim().to_lowercase() == name).then(|| value.trim().to_owned())
    })
}

fn points_at(url: &str, host: &IpAddr) -> bool {
    Link::parse(url).is_some_and(|link| !link.https && link.host == host.to_string())
}

/// Parse what a device on the network sent, unless it is nested too deeply.
fn parse_xml(text: &str) -> Option<roxmltree::Document<'_>> {
    nested_at_most(text, MAX_NESTING).then(|| roxmltree::Document::parse(text).ok()).flatten()
}

/// Whether no element of `xml` is more than `most` levels deep, found without
/// going deeper itself. Text that is not well-formed may pass, as the parser
/// stops where this does, but never with more levels than counted here.
fn nested_at_most(xml: &str, most: usize) -> bool {
    let (mut rest, mut depth) = (xml, 0usize);
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        // What these hold is not markup, whatever it looks like.
        let skipped = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")].into_iter().find(|(start, _)| rest.starts_with(start));
        if let Some((start, end)) = skipped {
            let Some(length) = rest[start.len()..].find(end) else { return true };
            rest = &rest[start.len() + length + end.len()..];
            continue;
        }
        if rest.starts_with("<!") {
            return false; // a document type: no router needs one
        }
        // The tag ends at the first '>' outside quotes.
        let mut quote = None;
        let end = rest.bytes().position(|b| {
            match quote {
                Some(open) if b == open => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None => return b == b'>',
            }
            false
        });
        let Some(end) = end else { return true };
        let tag = &rest[..end];
        if tag.starts_with("</") {
            depth = depth.saturating_sub(1);
        } else if !tag.ends_with('/') {
            depth += 1;
            if depth > most {
                return false;
            }
        }
        rest = &rest[end + 1..];
    }
    true
}

fn fault(answer: &str) -> Option<UpnpError> {
    let document = parse_xml(answer)?;
    let field = |name: &str| document.descendants().find(|n| n.tag_name().name() == name).map(|n| n.text().unwrap_or("").trim().to_owned());
    // Whatever answers on the local network wrote this: never show it raw.
    // It may end up in the relay's log, too, so only a number and plain words are
    // taken (as "ConflictInMappingEntry"): nothing that could be an address.
    let code = field("errorCode").map(|c| if c.len() <= 5 && c.bytes().all(|b| b.is_ascii_digit()) { c } else { "?".into() })?;
    let words = |d: &String| !d.is_empty() && d.chars().all(|c| c.is_ascii_alphabetic() || c == ' ');
    let reason = field("errorDescription").filter(words).map_or_else(|| "no reason given".into(), |d| printable(&d, 120));
    let answer = if code == NO_SUCH_ENTRY { Answer::NotForwarded } else { Answer::Refused };
    Some(UpnpError(format!("the router refused (UPnP error {code}: {reason})"), answer))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

// --- a small HTTP client -----------------------------------------------------------
//
// Two kinds of request leave this computer: SOAP over plain HTTP to the router
// (on the local network), and one HTTPS GET to a "what is my IP" service.
// Both get only what they need: one request per connection, an overall
// deadline, small caps on headers and body, no redirects, no proxies, no
// cookies. Plain HTTP goes only to a local address; HTTPS is checked against
// the system's certificate authorities, with TLS 1.3.

/// A web address in its parts: `http://192.168.1.1:5000/igd.xml?x=1`.
///
/// Only the plain form is taken: a name or a number as the host, and no
/// username before it. Whatever else a router sends is not used.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    https: bool,
    /// A name in lower case, or an IP address (without the brackets of IPv6).
    host: String,
    port: u16,
    /// What is asked for: the path and the query.
    target: String,
}

impl Link {
    fn parse(text: &str) -> Option<Link> {
        let (scheme, rest) = text.split_once("://")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        let (place, target) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (host, port) = match place.strip_prefix('[') {
            Some(v6) => {
                let (host, port) = v6.split_once(']')?;
                let port = if port.is_empty() { port } else { port.strip_prefix(':')? };
                (host.parse::<Ipv6Addr>().ok()?.to_string(), port)
            }
            None => {
                let (host, port) = place.split_once(':').unwrap_or((place, ""));
                let plain = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
                (plain.then(|| host.to_ascii_lowercase())?, port)
            }
        };
        let port = match port {
            "" if https => 443,
            "" => 80,
            port => port.bytes().all(|b| b.is_ascii_digit()).then(|| port.parse().ok())??,
        };
        Some(Link { https, host, port, target: target_of(target)? })
    }

    /// Where `to` leads from here: a whole address, a path on the same host, or
    /// one that starts at the folder of this one.
    fn join(&self, to: &str) -> Option<Link> {
        if let Some(link) = Link::parse(to) {
            return Some(link);
        }
        let path = self.target.split('?').next()?;
        let folder = if to.starts_with('/') { "" } else { &path[..=path.rfind('/')?] };
        Some(Link { target: target_of(&format!("{folder}{to}"))?, ..self.clone() })
    }

    /// The host as it stands in an address, and the port where it isn't the usual one.
    fn place(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        match (self.https, self.port) {
            (false, 80) | (true, 443) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", if self.https { "https" } else { "http" }, self.place(), self.target)
    }
}

/// A path and query as a request has them: from the first `/`, without the
/// part after `#`, and with `%20` for a space. None if it holds a control
/// character, such as a line break.
fn target_of(text: &str) -> Option<String> {
    let text = text.split('#').next()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    let mut target = String::from(if text.starts_with('/') { "" } else { "/" });
    for byte in text.bytes() {
        match byte {
            b if b.is_ascii_graphic() => target.push(b as char),
            b => target.push_str(&format!("%{b:02X}")),
        }
    }
    Some(target)
}

/// The headers of an answer: never more bytes, or lines, than this.
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

/// Where a request may go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// The router: plain HTTP to an address on the local network, never the internet.
    Lan,
    /// A web service: HTTPS only.
    Web,
}

#[derive(Debug)]
enum FetchError {
    /// The server answered with a status other than 2xx (redirects included: never followed).
    Status(u16, String),
    Other(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Status(code, _) => write!(f, "status {code}"),
            FetchError::Other(e) => f.write_str(e),
        }
    }
}

fn other(text: impl Into<String>) -> FetchError {
    FetchError::Other(text.into())
}

/// GET (or POST `body`, with its headers) `url`, all within `timeout`,
/// reading at most MAX_RESPONSE bytes of answer.
fn fetch(url: &str, body: Option<(&[u8], &[(&str, &str)])>, timeout: Duration, reach: Reach) -> Result<String, FetchError> {
    fetch_trusting(url, body, timeout, reach, crate::tls::system_config)
}

/// As `fetch`, with HTTPS checked by `trust` (the system's authorities, but for tests).
fn fetch_trusting(
    url: &str,
    body: Option<(&[u8], &[(&str, &str)])>,
    timeout: Duration,
    reach: Reach,
    trust: impl FnOnce() -> std::sync::Arc<rustls::ClientConfig>,
) -> Result<String, FetchError> {
    let deadline = Instant::now() + timeout;
    let link = Link::parse(url).ok_or_else(|| other("not a web address"))?;
    match (reach, link.https) {
        (Reach::Lan, false) if link.host.parse::<IpAddr>().is_ok_and(|ip| !is_public(&ip.to_string())) => {}
        (Reach::Lan, _) => return Err(other("a router is only asked over plain HTTP, at an address on your own network")),
        (Reach::Web, true) => {}
        (Reach::Web, false) => return Err(other("a web service is only asked over HTTPS")),
    }
    let request = request_bytes(&link, body)?;
    let tcp = connect(&link.host, link.port, deadline)?;
    let stream = Timed { tcp, deadline };
    if reach == Reach::Lan {
        exchange(stream, &request)
    } else {
        let name = rustls::pki_types::ServerName::try_from(link.host).map_err(|_| other("invalid host name"))?;
        let connection = rustls::ClientConnection::new(trust(), name).map_err(|e| other(e.to_string()))?;
        exchange(rustls::StreamOwned::new(connection, stream), &request)
    }
}

/// Download `url`, a file of at most `max` bytes, over HTTPS and within
/// `timeout`. `progress` hears how much of it is here, in percent.
pub fn download(url: &str, max: usize, timeout: Duration, progress: &dyn Fn(usize)) -> Result<Vec<u8>, String> {
    download_trusting(url, max, timeout, progress, crate::tls::system_config).map_err(|e| e.to_string())
}

fn download_trusting(
    url: &str,
    max: usize,
    timeout: Duration,
    progress: &dyn Fn(usize),
    trust: impl FnOnce() -> std::sync::Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, FetchError> {
    let deadline = Instant::now() + timeout;
    let link = Link::parse(url).filter(|link| link.https).ok_or_else(|| other("files are only downloaded over HTTPS"))?;
    let request = request_bytes(&link, None)?;
    let tcp = connect(&link.host, link.port, deadline)?;
    let name = rustls::pki_types::ServerName::try_from(link.host).map_err(|_| other("invalid host name"))?;
    let connection = rustls::ClientConnection::new(trust(), name).map_err(|e| other(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(connection, Timed { tcp, deadline });
    let failed = |e: std::io::Error| other(e.to_string());
    stream.write_all(&request).and_then(|()| stream.flush()).map_err(failed)?;
    let mut reader = Capped { inner: stream, buffer: Vec::new(), start: 0 };
    let (status, framing) = parse_head(&reader.head()?)?;
    if status != 200 {
        return Err(FetchError::Status(status, String::new()));
    }
    let Framing::Length(length) = framing else { return Err(other("the answer does not say how long the file is")) };
    if length > max {
        return Err(other("the file is too large"));
    }
    let mut file = reader.pending().to_vec();
    file.truncate(length);
    let (mut part, mut shown) = (vec![0; 64 * 1024], 101);
    while file.len() < length {
        let want = part.len().min(length - file.len());
        match reader.inner.read(&mut part[..want]).map_err(failed)? {
            0 => return Err(other("the download broke off")),
            n => file.extend_from_slice(&part[..n]),
        }
        let percent = file.len() * 100 / length;
        if percent != shown {
            shown = percent;
            progress(percent);
        }
    }
    Ok(file)
}

/// The request, refusing anything that would break out of its line.
fn request_bytes(link: &Link, body: Option<(&[u8], &[(&str, &str)])>) -> Result<Vec<u8>, FetchError> {
    let (target, host) = (&link.target, link.place());
    let method = if body.is_some() { "POST" } else { "GET" };
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n");
    let (data, headers) = body.unwrap_or((&[], &[]));
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if body.is_some() {
        head.push_str(&format!("Content-Length: {}\r\n", data.len()));
    }
    // A router wrote the service name that goes into SOAPAction: no line breaks may sneak in.
    let fields = [target.as_str(), host.as_str()].into_iter().chain(headers.iter().flat_map(|(name, value)| [*name, *value]));
    if fields.into_iter().any(|field| field.chars().any(char::is_control)) {
        return Err(other("the request would not be valid"));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(data);
    Ok(bytes)
}

/// A TCP connection to `host:port` before `deadline`, trying each of its addresses.
fn connect(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, FetchError> {
    let mut last = other(format!("{host} has no address"));
    for address in resolve(host, port, deadline)? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(other("timed out"));
        }
        match TcpStream::connect_timeout(&address, left) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = other(e.to_string()),
        }
    }
    Err(last)
}

/// The addresses of `host`, looked up before `deadline` (the system's lookup
/// has no timeout of its own, so it runs on a thread we stop waiting for).
fn resolve(host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>, FetchError> {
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
        Ok(Err(e)) => Err(other(format!("cannot find {host}: {e}"))),
        Err(_) => Err(other(format!("cannot find {host}: timed out"))),
    }
}

/// A TCP stream whose every read and write must finish before one deadline.
struct Timed {
    tcp: TcpStream,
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
        self.tcp.set_read_timeout(Some(self.time_left()?))?;
        self.tcp.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.time_left()?))?;
        self.tcp.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Send the request, read the answer: its body as text if the status is 2xx.
fn exchange(mut stream: impl Read + Write, request: &[u8]) -> Result<String, FetchError> {
    let failed = |e: std::io::Error| other(e.to_string());
    stream.write_all(request).map_err(failed)?;
    stream.flush().map_err(failed)?;
    let mut reader = Capped { inner: stream, buffer: Vec::new(), start: 0 };
    let head = reader.head()?;
    let (status, framing) = parse_head(&head)?;
    let body = match framing {
        Framing::Length(length) if length > MAX_RESPONSE as usize => return Err(other("the answer is too large")),
        Framing::Length(length) => reader.exactly(length)?,
        Framing::Chunked => reader.chunked()?,
        Framing::UntilClosed => reader.until_closed()?,
    };
    let text = String::from_utf8(body).map_err(|_| other("the answer is not text"));
    if !(200..300).contains(&status) {
        return Err(FetchError::Status(status, text.unwrap_or_default()));
    }
    text
}

enum Framing {
    Length(usize),
    Chunked,
    UntilClosed,
}

/// The status, and how the body is delimited, from the status line and headers.
fn parse_head(head: &str) -> Result<(u16, Framing), FetchError> {
    let invalid = || other("the answer is not valid HTTP");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let status: u16 = code.parse().map_err(|_| invalid())?;
    let mut framing = Framing::UntilClosed;
    for (count, line) in lines.filter(|l| !l.is_empty()).enumerate() {
        if count >= MAX_HEADERS {
            return Err(other("the answer has too many headers"));
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(other("the answer's encoding is not supported"));
            }
            framing = Framing::Chunked;
        } else if name.eq_ignore_ascii_case("content-length") && !matches!(framing, Framing::Chunked) {
            if value.is_empty() || value.len() > 12 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            framing = Framing::Length(value.parse().map_err(|_| invalid())?);
        }
    }
    Ok((status, framing))
}

/// Reads an answer from `inner` without ever holding more than its caps.
struct Capped<S> {
    inner: S,
    /// Read but not yet used: `buffer[start..]`.
    buffer: Vec<u8>,
    start: usize,
}

impl<S: Read> Capped<S> {
    /// Read more into the buffer; false at the end of the stream.
    fn fill(&mut self) -> Result<bool, FetchError> {
        // Framing (chunk lines) counts too: a body of one-byte chunks must not pin megabytes.
        if self.buffer.len() > MAX_HEADER_BYTES + 2 * MAX_RESPONSE as usize {
            return Err(other("the answer is too large"));
        }
        let mut chunk = [0u8; 8192];
        match self.inner.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.buffer.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            // A TLS server that hangs up without saying goodbye: the body's
            // framing still tells whether everything arrived.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(other(e.to_string())),
        }
    }

    fn pending(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    /// The status line and headers, up to the blank line after them.
    fn head(&mut self) -> Result<String, FetchError> {
        loop {
            if let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                self.start = end + 4;
                return Ok(self.buffer[..end].iter().map(|&b| b as char).collect());
                // latin-1
            }
            if self.buffer.len() > MAX_HEADER_BYTES {
                return Err(other("the answer's headers are too large"));
            }
            if !self.fill()? {
                return Err(other("the answer ended early"));
            }
        }
    }

    fn exactly(&mut self, length: usize) -> Result<Vec<u8>, FetchError> {
        while self.pending().len() < length {
            if !self.fill()? {
                return Err(other("the answer ended early"));
            }
        }
        let body = self.pending()[..length].to_vec();
        self.start += length;
        Ok(body)
    }

    fn until_closed(&mut self) -> Result<Vec<u8>, FetchError> {
        while self.fill()? {
            if self.pending().len() > MAX_RESPONSE as usize {
                return Err(other("the answer is too large"));
            }
        }
        Ok(self.pending().to_vec())
    }

    /// One line (without its CRLF), at most `max` bytes.
    fn line(&mut self, max: usize) -> Result<String, FetchError> {
        loop {
            if let Some(end) = self.pending().windows(2).position(|w| w == b"\r\n") {
                let line = self.pending()[..end].iter().map(|&b| b as char).collect();
                self.start += end + 2;
                return Ok(line);
            }
            if self.pending().len() > max {
                return Err(other("the answer is not valid HTTP"));
            }
            if !self.fill()? {
                return Err(other("the answer ended early"));
            }
        }
    }

    /// A chunked body, whole, if it fits in MAX_RESPONSE.
    fn chunked(&mut self) -> Result<Vec<u8>, FetchError> {
        let mut body = Vec::new();
        loop {
            let line = self.line(1024)?;
            let size = line.split(';').next().unwrap_or("").trim();
            if size.is_empty() || size.len() > 8 {
                return Err(other("the answer is not valid HTTP"));
            }
            let size = usize::from_str_radix(size, 16).map_err(|_| other("the answer is not valid HTTP"))?;
            if body.len().saturating_add(size) > MAX_RESPONSE as usize {
                return Err(other("the answer is too large"));
            }
            if size == 0 {
                return Ok(body); // trailers, if any, are not needed
            }
            body.extend_from_slice(&self.exactly(size)?);
            if !self.line(2)?.is_empty() {
                return Err(other("the answer is not valid HTTP"));
            }
        }
    }
}

// --- the web -------------------------------------------------------------------------

/// Your public address as a "what is my IP" service sees it (over HTTPS); None if none answers sensibly.
pub fn web_address(services: &[&str], timeout: Duration) -> Option<String> {
    web_address_via(services, timeout, Reach::Web)
}

fn web_address_via(services: &[&str], timeout: Duration, reach: Reach) -> Option<String> {
    services.iter().find_map(|url| {
        let text = fetch(url, None, timeout, reach).ok()?;
        let text = text.trim();
        is_public(text).then(|| text.parse::<IpAddr>().ok().map(|ip| ip.to_string())).flatten()
    })
}

// --- all together --------------------------------------------------------------------

/// Where friends on the internet reach a relay on this computer's `port`,
/// with the port forwarded by the router if it lets us. Takes about 10
/// seconds at most: 5 for the router, 5 for each web service tried.
pub fn find_address(port: u16) -> Address {
    find_address_with(
        port,
        || Gateway::discover(Duration::from_secs(5), SSDP_ADDRESS),
        || web_address(&WEB_SERVICES, Duration::from_secs(5)),
        local_address,
    )
}

/// As `find_address`, with each source given. The web service is asked even
/// when the router answers, to check the router: anything on the network can
/// answer as the router, while the web service answers over HTTPS.
pub fn find_address_with(
    port: u16,
    discover: impl FnOnce() -> Option<Gateway>,
    web: impl FnOnce() -> Option<String>,
    local: impl FnOnce() -> Option<String>,
) -> Address {
    let mut address = Address { local: local(), ..Address::default() };
    let router = match discover() {
        None => {
            address.notes.push("Your router did not answer (UPnP is off, or not supported).".into());
            None
        }
        Some(gateway) => {
            let router = router_public_address(&gateway, &mut address.notes);
            forward_port(&mut address, gateway, port);
            router
        }
    };
    let web = web();
    match (router, web) {
        (Some(router), Some(web)) if router == web => {
            address.public = Some(web);
            address.confirmed = true;
        }
        (Some(router), Some(web)) => {
            address.notes.push(format!(
                "Your router says your public address is {router}, but a web service sees {web}. Using {web}. If you \
                 use a VPN, that explains it (and friends may not reach you); otherwise a device on your network may \
                 be posing as your router."
            ));
            address.public = Some(web.clone());
            address.mismatch = Some((router, web));
        }
        (None, Some(web)) => {
            address.public = Some(web);
            address.confirmed = true;
        }
        (Some(router), None) => address.public = Some(router), // the router's word only: not confirmed
        (None, None) => {}
    }
    if address.public.is_none() {
        address.notes.push("Could not find your public address.".into());
        if let Some(local) = address.local.clone() {
            address.notes.push(format!("Using your local address, {local}: only people on your own network can connect."));
            address.public = Some(local);
        }
    } else if !address.forwarded {
        let place = address.local.as_ref().map_or(" to this computer".to_string(), |l| format!(" to {l}"));
        address.notes.push(format!(
            "Forward TCP port {port} on your router{place}: open your router's settings (often http://192.168.1.1 or \
             http://192.168.0.1) and look for 'port forwarding'."
        ));
    }
    address
}

/// The router's own public address, if it tells one that is public; why not, in `notes`.
fn router_public_address(gateway: &Gateway, notes: &mut Vec<String>) -> Option<String> {
    let router = match gateway.external_address() {
        Ok(router) => router,
        Err(e) => {
            notes.push(format!("Could not ask your router for its address: {e}."));
            return None;
        }
    };
    // Shown only as an address we parsed: the router wrote this text.
    let Ok(parsed) = router.trim().parse::<IpAddr>() else {
        notes.push("Your router answered with something that is not an internet address.".into());
        return None;
    };
    if router == parsed.to_string() && is_public(&router) {
        return Some(router);
    }
    notes.push(format!(
        "Your router's own internet address, {parsed}, is not a public one: your internet provider may share \
         one address among many customers, or there is a second router in between. Friends on the internet \
         may not reach you then; ask your provider for a public address, or have a friend with one run the relay."
    ));
    None
}

/// Ask the router to forward `port` to this computer; notes why not if it will not.
fn forward_port(address: &mut Address, gateway: Gateway, port: u16) {
    let Some(local) = address.local.clone() else { return };
    match gateway.forward(port, &local) {
        Ok(lease) => {
            address.lease = lease;
            address.forwarded = true;
            address.gateway = Some(gateway);
        }
        Err(e) => {
            address.notes.push(format!("Could not open port {port} on your router: {e}."));
            if e.1 == Answer::None {
                address.gateway = Some(gateway); // it may be open all the same: for `close_port`
            }
        }
    }
}

/// Close the port the router opened, now that the relay has stopped. Err: it
/// stays open (until the forwarding ends, if it has an end), and why.
///
/// If a relay on this computer still listens there (`chatty host` was run
/// while `chatty serve` runs), the port is that one's to close.
pub fn close_port(address: &Address, port: u16) -> Result<(), UpnpError> {
    let taken = || std::net::TcpListener::bind(("0.0.0.0", port)).is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse);
    close_port_unless(taken, address, port)
}

fn close_port_unless(taken: impl FnOnce() -> bool, address: &Address, port: u16) -> Result<(), UpnpError> {
    match (&address.gateway, &address.local) {
        (Some(gateway), Some(local)) if !taken() => gateway.close(port, local, address.forwarded),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

    fn description(control: &str, service: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList><device><deviceList><device><serviceList>
    <service><serviceType>{service}</serviceType><controlURL>{control}</controlURL></service>
  </serviceList></device></deviceList></device></deviceList>
</device></root>"#
        )
    }

    fn fault_body(code: u32, text: &str) -> String {
        format!(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
<errorCode>{code}</errorCode><errorDescription>{text}</errorDescription></UPnPError></detail></s:Fault>
</s:Body></s:Envelope>"#
        )
    }

    #[derive(Default)]
    struct RouterState {
        external: String,
        description: String,
        /// Lease durations refused (None: every AddPortMapping).
        refuse: Vec<Option<u32>>,
        mappings: Vec<HashMap<String, String>>,
    }

    use std::collections::HashMap;

    /// A home router on localhost: answers UPnP searches, and forwards ports when asked.
    struct Router {
        state: Arc<Mutex<RouterState>>,
        http_port: u16,
        ssdp: String,
        location_host: Arc<Mutex<String>>,
    }

    fn field(body: &str, name: &str) -> String {
        body.split(&format!("<{name}>")).nth(1).and_then(|rest| rest.split('<').next()).unwrap_or("").to_owned()
    }

    fn respond(stream: &mut std::net::TcpStream, status: u16, body: &str) {
        let _ = write!(
            stream,
            "HTTP/1.1 {status} X\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    fn soap_response(action: &str, inner: &str) -> String {
        format!(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:{action}Response xmlns:u="{SERVICE}">{inner}</u:{action}Response></s:Body></s:Envelope>"#
        )
    }

    impl Router {
        fn start(external: &str) -> Router {
            let state = Arc::new(Mutex::new(RouterState {
                external: external.into(),
                description: description("/ctl", SERVICE),
                ..Default::default()
            }));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let http_port = listener.local_addr().unwrap().port();
            let shared = state.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    reader.read_line(&mut request_line).unwrap();
                    let (mut length, mut action) = (0, String::new());
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        let (key, value) = line.split_once(':').unwrap();
                        match key.to_lowercase().as_str() {
                            "content-length" => length = value.trim().parse().unwrap(),
                            "soapaction" => action = value.trim().trim_matches('"').split('#').nth(1).unwrap().to_owned(),
                            _ => {}
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let body = String::from_utf8(body).unwrap();
                    let mut state = shared.lock().unwrap();
                    if request_line.starts_with("GET") {
                        respond(&mut stream, 200, &state.description);
                    } else if action == "GetExternalIPAddress" {
                        let inner = format!("<NewExternalIPAddress>{}</NewExternalIPAddress>", state.external);
                        respond(&mut stream, 200, &soap_response(&action, &inner));
                    } else if action == "AddPortMapping" {
                        let lease: u32 = field(&body, "NewLeaseDuration").parse().unwrap();
                        if state.refuse.contains(&None) {
                            respond(&mut stream, 500, &fault_body(718, "ConflictInMappingEntry"));
                        } else if state.refuse.contains(&Some(lease)) {
                            respond(&mut stream, 500, &fault_body(725, "OnlyPermanentLeasesSupported"));
                        } else {
                            let mapping = [
                                "NewExternalPort",
                                "NewProtocol",
                                "NewInternalPort",
                                "NewInternalClient",
                                "NewLeaseDuration",
                                "NewPortMappingDescription",
                            ]
                            .iter()
                            .map(|f| (f.to_string(), field(&body, f)))
                            .collect();
                            state.mappings.push(mapping);
                            respond(&mut stream, 200, &soap_response(&action, ""));
                        }
                    } else if action == "GetSpecificPortMappingEntry" {
                        let port = field(&body, "NewExternalPort");
                        match state.mappings.iter().find(|m| m["NewExternalPort"] == port) {
                            Some(m) => {
                                let inner = format!("<NewInternalClient>{}</NewInternalClient>", m["NewInternalClient"]);
                                respond(&mut stream, 200, &soap_response(&action, &inner));
                            }
                            None => respond(&mut stream, 500, &fault_body(714, "NoSuchEntryInArray")),
                        }
                    } else if action == "DeletePortMapping" {
                        let port = field(&body, "NewExternalPort");
                        state.mappings.retain(|m| m["NewExternalPort"] != port || field(&body, "NewProtocol") != m["NewProtocol"]);
                        respond(&mut stream, 200, &soap_response(&action, ""));
                    }
                }
            });
            // SSDP: answer every search with where the description is.
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let ssdp = udp.local_addr().unwrap().to_string();
            let location_host = Arc::new(Mutex::new("127.0.0.1".to_string()));
            let host = location_host.clone();
            std::thread::spawn(move || {
                let mut buffer = [0u8; 2048];
                while let Ok((_, from)) = udp.recv_from(&mut buffer) {
                    let host = host.lock().unwrap().clone();
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://{host}:{http_port}/desc.xml\r\nST: x\r\n\r\n"
                    );
                    let _ = udp.send_to(answer.as_bytes(), from);
                }
            });
            Router { state, http_port, ssdp, location_host }
        }

        /// As `Gateway::discover`, with this router (on 127.0.0.1) as the one the computer uses.
        fn discover(&self) -> Option<Gateway> {
            Gateway::discover_from(Duration::from_millis(500), &self.ssdp, &|ip| ip == IpAddr::from([127, 0, 0, 1]))
        }
    }

    #[test]
    fn a_router_is_found_and_tells_its_public_address() {
        let router = Router::start("84.15.1.2");
        let gateway = router.discover().unwrap();
        assert_eq!(gateway.control_url, format!("http://127.0.0.1:{}/ctl", router.http_port));
        assert_eq!(gateway.service, SERVICE);
        assert_eq!(gateway.external_address().unwrap(), "84.15.1.2");
    }

    #[test]
    fn the_router_forwards_the_relay_s_port_for_a_while_or_for_good_and_forgets_it() {
        let router = Router::start("84.15.1.2");
        let gateway = router.discover().unwrap();
        assert_eq!(gateway.forward(7777, "192.168.1.20").unwrap(), LEASE);
        let mapping = router.state.lock().unwrap().mappings[0].clone();
        assert_eq!(mapping["NewExternalPort"], "7777");
        assert_eq!(mapping["NewInternalPort"], "7777");
        assert_eq!(mapping["NewProtocol"], "TCP");
        assert_eq!(mapping["NewInternalClient"], "192.168.1.20");
        assert_eq!(mapping["NewLeaseDuration"], LEASE.to_string());
        assert_eq!(mapping["NewPortMappingDescription"], "TCP 7777"); // not who asked
        gateway.unforward(7777).unwrap();
        assert!(router.state.lock().unwrap().mappings.is_empty());

        // A router that takes only forwardings for good.
        router.state.lock().unwrap().refuse = vec![Some(LEASE)];
        let gateway = router.discover().unwrap();
        assert_eq!(gateway.forward(7777, "192.168.1.20").unwrap(), 0);
        assert_eq!(router.state.lock().unwrap().mappings[0]["NewLeaseDuration"], "0");
        gateway.unforward(7777).unwrap();
        assert!(router.state.lock().unwrap().mappings.is_empty());
    }

    /// What `find_address` finds behind `router`, for a relay at 127.0.0.1:7777.
    fn opened(router: &Router) -> Address {
        find_address_with(7777, || router.discover(), || None, || Some("127.0.0.1".into()))
    }

    /// `close_port`, with no other relay on this computer.
    fn close(address: &Address) -> Result<(), UpnpError> {
        close_port_unless(|| false, address, 7777)
    }

    #[test]
    fn the_port_is_closed_when_the_relay_stops() {
        for refuse in [vec![Some(LEASE)], vec![]] {
            let router = Router::start("84.15.1.2");
            let for_good = !refuse.is_empty();
            router.state.lock().unwrap().refuse = refuse;
            let address = opened(&router);
            assert!(address.forwarded && (address.lease == 0) == for_good);
            assert_eq!(router.state.lock().unwrap().mappings.len(), 1);
            close(&address).unwrap();
            assert!(router.state.lock().unwrap().mappings.is_empty());
            // A renewal that was still on its way does not open it again.
            assert!(address.gateway.as_ref().unwrap().forward(7777, "127.0.0.1").is_err());
            assert!(router.state.lock().unwrap().mappings.is_empty());
            // Closed already (it ended, or the router restarted): nothing to complain about.
            close(&address).unwrap();
        }
    }

    #[test]
    fn the_port_of_a_relay_that_still_runs_stays_open() {
        let router = Router::start("84.15.1.2");
        let running = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = running.local_addr().unwrap().port();
        let address = find_address_with(port, || router.discover(), || None, || Some("127.0.0.1".into()));
        close_port(&address, port).unwrap();
        assert_eq!(router.state.lock().unwrap().mappings.len(), 1);
        drop(running);
        close_port(&address, port).unwrap();
        assert!(router.state.lock().unwrap().mappings.is_empty());
    }

    #[test]
    fn a_port_the_router_opened_without_saying_so_is_closed_too() {
        let router = Router::start("84.15.1.2");
        let mut address = opened(&router);
        (address.forwarded, address.lease) = (false, 0); // as after an answer that got lost
        close(&address).unwrap();
        assert!(router.state.lock().unwrap().mappings.is_empty());
        // An answer that says neither yes nor no: asked once, and the router is remembered.
        let (url, asked) = raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(), Duration::ZERO);
        let mut address = Address { local: Some("127.0.0.1".into()), ..Address::default() };
        forward_port(&mut address, Gateway::new(&url, SERVICE, PER_ROUTER), 7777);
        assert!(!address.forwarded && address.gateway.is_some());
        assert_eq!(*asked.lock().unwrap(), 1);
    }

    #[test]
    fn a_port_that_now_leads_to_another_computer_is_left_alone() {
        let router = Router::start("84.15.1.2");
        let address = opened(&router);
        router.state.lock().unwrap().mappings[0].insert("NewInternalClient".into(), "192.168.1.77".into());
        close(&address).unwrap();
        assert_eq!(router.state.lock().unwrap().mappings.len(), 1);
    }

    #[test]
    fn a_failed_renewal_never_opens_the_port_for_good() {
        let router = Router::start("84.15.1.2");
        let gateway = opened(&router).gateway.unwrap();
        router.state.lock().unwrap().mappings.clear();
        router.state.lock().unwrap().refuse = vec![Some(LEASE)];
        assert!(gateway.forward(7777, "127.0.0.1").is_err());
        assert!(router.state.lock().unwrap().mappings.is_empty());
    }

    #[test]
    fn a_router_that_does_not_answer_is_not_asked_for_a_port_for_good() {
        let (url, asked) = raw_server(Vec::new(), Duration::ZERO); // hangs up without a word
        let error = Gateway::new(&url, SERVICE, PER_ROUTER).forward(7777, "127.0.0.1").unwrap_err();
        assert!(error.0.contains("did not answer"), "{error}");
        assert_eq!(*asked.lock().unwrap(), 1);
    }

    #[test]
    fn requests_do_not_say_that_chatty_sends_them() {
        for body in [None, Some((b"x".as_slice(), [("A", "b")].as_slice()))] {
            let request = request_bytes(&Link::parse("http://192.168.1.1/").unwrap(), body).unwrap();
            assert!(!String::from_utf8(request).unwrap().to_lowercase().contains("chatty"));
        }
    }

    #[test]
    fn xml_nested_without_end_does_not_exhaust_the_stack() {
        let nested = |levels: usize| format!("{}{}", "<a>".repeat(levels), "</a>".repeat(levels));
        // On a small stack, as on another system: a parser that calls itself for each level would crash there.
        let deep = std::thread::Builder::new().stack_size(1 << 20).spawn(move || {
            [
                nested(200_000),
                "<a>".repeat(200_000),
                format!("<r><!-- > -->{}</r>", nested(100_000)),
                format!("<r x='>' y=\"'>\">{}</r>", nested(100_000)),
                format!("<r><![CDATA[</a>]]>{}</r>", nested(100_000)),
                format!("<r>{}</r>", "<a x='/>'>".repeat(100_000)),
                format!("<!DOCTYPE r [<!ENTITY e '{}'>]><r>&e;</r>", nested(100)),
            ]
            .iter()
            .all(|xml| parse_xml(xml).is_none())
        });
        assert!(deep.unwrap().join().unwrap());
        assert!(parse_xml(&nested(MAX_NESTING)).is_some() && parse_xml(&nested(MAX_NESTING + 1)).is_none());
        // Many elements side by side, or closed at once, are not deep; nor is what only looks like one.
        for flat in ["<a/>", "<a></a>", "<!-- <a> -->", "<![CDATA[<a>]]>", "<?a <a> ?>", "<a b=\"/>\"/>"] {
            assert!(parse_xml(&format!("<r>{}</r>", flat.repeat(100))).is_some(), "{flat}");
        }
    }

    #[test]
    fn a_router_s_refusal_says_why() {
        let router = Router::start("84.15.1.2");
        router.state.lock().unwrap().refuse = vec![None];
        let error = router.discover().unwrap().forward(7777, "192.168.1.20").unwrap_err();
        assert_eq!(error.0, "the router refused (UPnP error 718: ConflictInMappingEntry)");
    }

    #[test]
    fn a_hostile_router_cannot_write_to_the_terminal() {
        // XML can carry C1 controls (U+009B is a one-byte CSI on many terminals) and bidi overrides.
        let nasty = "\u{9b}2J\u{9b}31mOWNED\u{202e}gnp.exe";
        let router = Router::start(nasty);
        router.state.lock().unwrap().refuse = vec![None];
        let error = router.discover().unwrap().forward(7777, "192.168.1.20").unwrap_err();
        assert!(protocol_printable(&error.0), "{:?}", error.0);
        router.state.lock().unwrap().description = description("/ctl", SERVICE);
        let fault = fault(&fault_body(718, &format!("{nasty}{}", "x".repeat(10_000)))).unwrap().0;
        assert!(protocol_printable(&fault) && fault.chars().count() < 300, "{fault:?}");
        let address = find_address_with(7777, || router.discover(), || None, || Some("192.168.1.20".into()));
        for note in &address.notes {
            assert!(protocol_printable(note), "{note:?}");
            assert!(!note.contains("OWNED"), "{note:?}");
        }
        let private = Router::start("10.1.2.3");
        let address = find_address_with(7777, || private.discover(), || None, || None);
        assert!(address.notes.iter().any(|n| n.contains("10.1.2.3")));
    }

    fn protocol_printable(text: &str) -> bool {
        crate::protocol::is_printable(text.trim_end_matches('…'))
    }

    #[test]
    fn nothing_answering_means_no_router() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap().to_string();
        assert!(Gateway::discover_from(Duration::from_millis(200), &address, &|_| true).is_none());
    }

    #[test]
    fn an_answer_pointing_at_another_computer_is_ignored() {
        let router = Router::start("84.15.1.2");
        *router.location_host.lock().unwrap() = "192.0.2.7".into();
        assert!(router.discover().is_none());
    }

    #[test]
    fn a_router_may_only_point_at_itself_for_its_control() {
        let router = Router::start("84.15.1.2");
        router.state.lock().unwrap().description = description("http://192.0.2.7/ctl", SERVICE);
        assert!(router.discover().is_none());
    }

    #[test]
    fn a_web_address_is_taken_apart_and_put_together_again() {
        for (text, host, port, target) in [
            ("http://192.168.1.1:5000/igd.xml?x=1#top", "192.168.1.1", 5000, "/igd.xml?x=1"),
            ("HTTP://Router.Home", "router.home", 80, "/"),
            ("https://api.ipify.org", "api.ipify.org", 443, "/"),
            ("http://[FE80:0::1]:49000/a b/ž.xml", "fe80::1", 49000, "/a%20b/%C5%BE.xml"),
            ("http://192.168.1.1?ip", "192.168.1.1", 80, "/?ip"),
        ] {
            let link = Link::parse(text).unwrap();
            assert_eq!((link.host.as_str(), link.port, link.target.as_str()), (host, port, target));
            assert_eq!(Link::parse(&link.to_string()), Some(link), "{text}");
        }
        for text in [
            "",
            "192.168.1.1/igd.xml",
            "ftp://192.168.1.1/",
            "http://",
            "http:///igd.xml",
            "http://192.168.1.1@evil.example/",
            "http://192.168.1.1\\@evil.example/",
            "http://192.168.1.1:80:80/",
            "http://192.168.1.1:+80/",
            "http://192.168.1.1:65536/",
            "http://[192.168.1.1]/",
            "http://[::1/",
            "http://[::1]80/",
            "http://192.168.1.1/a\r\nHost: evil.example",
        ] {
            assert_eq!(Link::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_router_names_its_control_address_in_full_or_from_where_it_is() {
        let base = Link::parse("http://192.168.1.1:5000/upnp/igd.xml?x=/1").unwrap();
        for (to, leads_to) in [
            ("http://192.168.1.1:80/ctl", "http://192.168.1.1/ctl"),
            ("/ctl/IPConn?a", "http://192.168.1.1:5000/ctl/IPConn?a"),
            ("ctl/IPConn", "http://192.168.1.1:5000/upnp/ctl/IPConn"),
            ("ctl?from=http://x/", "http://192.168.1.1:5000/upnp/ctl?from=http://x/"),
            // Two slashes start the name of another host in a browser. Here, the router stays the host.
            ("//evil.example/ctl", "http://192.168.1.1:5000//evil.example/ctl"),
        ] {
            assert_eq!(base.join(to).unwrap().to_string(), leads_to, "{to}");
        }
        assert_eq!(base.join("ctl\r\nX: y"), None);
    }

    #[test]
    fn a_router_without_port_forwarding_or_with_a_broken_description_is_no_gateway() {
        let router = Router::start("84.15.1.2");
        router.state.lock().unwrap().description = description("/ctl", "urn:schemas-upnp-org:service:Layer3Forwarding:1");
        assert!(router.discover().is_none());
        router.state.lock().unwrap().description = "<root><unclosed>".into();
        assert!(router.discover().is_none());
        // No entity expansion: a document type is refused outright.
        router.state.lock().unwrap().description =
            format!("<!DOCTYPE r [<!ENTITY a \"aaaa\">]>{}", description("/ctl", SERVICE).replace("<?xml version=\"1.0\"?>", ""));
        assert!(router.discover().is_none());
    }

    #[test]
    fn public_addresses_are_told_apart_from_private_and_reserved_ones() {
        for public in ["84.15.1.2", "8.8.8.8", "2a00:1450:4001:80b::200e"] {
            assert!(is_public(public), "{public}");
        }
        for not_public in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.9",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "not an address",
            "",
            "84.15.1.2 ",
        ] {
            assert!(!is_public(not_public), "{not_public}");
        }
    }

    fn website(answer: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                }
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    #[test]
    fn a_web_service_tells_the_public_address_and_nonsense_is_not_taken() {
        let good = website("84.15.1.2\n");
        assert_eq!(web_address_via(&[&good], Duration::from_secs(2), Reach::Lan).as_deref(), Some("84.15.1.2"));
        for answer in ["192.168.1.1", "<html>hello</html>", ""] {
            let bad = website(answer);
            assert_eq!(web_address_via(&[&bad], Duration::from_secs(2), Reach::Lan), None);
        }
        let bad = website("10.1.1.1");
        assert_eq!(web_address_via(&[&bad, &good], Duration::from_secs(2), Reach::Lan).as_deref(), Some("84.15.1.2"));
    }

    /// A web server on localhost that answers every request with `answer`, as
    /// given (status line and all), sent in pieces `pause` apart. Counts requests.
    fn raw_server(answer: Vec<u8>, pause: Duration) -> (String, Arc<Mutex<usize>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                *counted.lock().unwrap() += 1;
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let mut request = [0u8; 4096];
                    let _ = stream.read(&mut request);
                    for piece in answer.chunks(if pause.is_zero() { usize::MAX } else { 1 }) {
                        if stream.write_all(piece).is_err() {
                            return;
                        }
                        std::thread::sleep(pause);
                    }
                });
            }
        });
        (format!("http://127.0.0.1:{port}/"), hits)
    }

    fn get(url: &str) -> Result<String, FetchError> {
        fetch(url, None, Duration::from_secs(2), Reach::Lan)
    }

    #[test]
    fn answers_are_read_with_content_length_chunked_or_until_closed() {
        let (url, _) = raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello, and more".to_vec(), Duration::ZERO);
        assert_eq!(get(&url).unwrap(), "hello");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (url, _) = raw_server(chunked.to_vec(), Duration::ZERO);
        assert_eq!(get(&url).unwrap(), "hello world");
        let (url, _) = raw_server(b"HTTP/1.0 200 OK\r\n\r\n84.15.1.2".to_vec(), Duration::ZERO);
        assert_eq!(get(&url).unwrap(), "84.15.1.2");
        let (url, _) = raw_server(b"HTTP/1.1 500 X\r\nContent-Length: 4\r\n\r\nfail".to_vec(), Duration::ZERO);
        assert!(matches!(get(&url), Err(FetchError::Status(500, body)) if body == "fail"));
    }

    #[test]
    fn an_answer_larger_than_the_cap_is_refused_without_reading_it_all() {
        let huge = 10 << 20;
        let mut stream = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        stream.resize(stream.len() + huge, b'a');
        let (url, _) = raw_server(stream, Duration::ZERO);
        let started = Instant::now();
        assert!(get(&url).unwrap_err().to_string().contains("too large"));
        assert!(started.elapsed() < Duration::from_secs(2));
        let (url, _) = raw_server(format!("HTTP/1.1 200 OK\r\nContent-Length: {huge}\r\n\r\n").into_bytes(), Duration::ZERO);
        assert!(get(&url).unwrap_err().to_string().contains("too large"));
        // Many one-byte chunks with long extensions: the framing counts too.
        let mut chunks = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..20_000 {
            chunks.extend_from_slice(format!("1;{}\r\na\r\n", "x".repeat(1000)).as_bytes());
        }
        let (url, _) = raw_server(chunks, Duration::ZERO);
        assert!(get(&url).unwrap_err().to_string().contains("too large"));
        // Endless headers.
        let mut headers = b"HTTP/1.1 200 OK\r\n".to_vec();
        headers.extend(std::iter::repeat_n(b"X-A: b\r\n".as_slice(), 10_000).flatten());
        let (url, _) = raw_server(headers.clone(), Duration::ZERO);
        assert!(get(&url).unwrap_err().to_string().contains("too large"));
        let few = [b"HTTP/1.1 200 OK\r\n".as_slice(), &headers[17..17 + 8 * 100], b"\r\nok"].concat();
        let (url, _) = raw_server(few, Duration::ZERO);
        assert!(get(&url).unwrap_err().to_string().contains("too many headers"));
    }

    /// A stream that reads from canned bytes and swallows writes.
    struct Canned(std::io::Cursor<Vec<u8>>);

    impl Read for Canned {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl Write for Canned {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn mangled_answers_never_panic() {
        let seeds: [&[u8]; 4] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nffffffff\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.0 500 X\r\nContent-Length: 999999999999\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\n\r\n",
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let rounds: usize = std::env::var("CHATTY_FUZZ_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(3000);
        for round in 0..rounds {
            let mut input = seeds[round % seeds.len()].to_vec();
            for _ in 0..1 + next() % 8 {
                let at = (next() as usize) % (input.len() + 1);
                match next() % 4 {
                    0 if at < input.len() => input[at] = next() as u8,
                    1 => {
                        let alphabet = b"\r\n:;0123456789abcdefHTTP/1.1 ";
                        input.insert(at, alphabet[next() as usize % alphabet.len()]);
                    }
                    2 if at < input.len() => {
                        input.remove(at);
                    }
                    _ => input.truncate(at),
                }
            }
            let _ = exchange(Canned(std::io::Cursor::new(input)), b"GET / HTTP/1.1\r\n\r\n");
        }
    }

    #[test]
    fn redirects_are_not_followed() {
        let (elsewhere, hits) = raw_server(b"HTTP/1.1 200 OK\r\n\r\n84.15.1.2".to_vec(), Duration::ZERO);
        let redirect = format!("HTTP/1.1 302 Found\r\nLocation: {elsewhere}\r\nContent-Length: 0\r\n\r\n");
        let (url, _) = raw_server(redirect.into_bytes(), Duration::ZERO);
        assert!(matches!(get(&url), Err(FetchError::Status(302, _))));
        assert_eq!(web_address_via(&[&url], Duration::from_secs(2), Reach::Lan), None);
        assert_eq!(*hits.lock().unwrap(), 0);
    }

    #[test]
    fn a_slow_answer_runs_into_one_deadline() {
        let (url, _) = raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n".repeat(4), Duration::from_millis(30));
        let started = Instant::now();
        assert!(fetch(&url, None, Duration::from_millis(500), Reach::Lan).is_err());
        assert!(started.elapsed() < Duration::from_millis(1500), "{:?}", started.elapsed());
    }

    #[test]
    fn plain_http_only_on_the_local_network_and_https_only_on_the_web() {
        let (url, hits) = raw_server(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec(), Duration::ZERO);
        assert!(fetch(&url, None, Duration::from_secs(1), Reach::Web).unwrap_err().to_string().contains("only asked over HTTPS"));
        for refused in ["http://8.8.8.8/", "https://127.0.0.1/", "http://router.example/", "http://0x7f.1/", "http://127.0.0.1./"] {
            let error = fetch(refused, None, Duration::from_secs(1), Reach::Lan).unwrap_err().to_string();
            assert!(error.contains("own network"), "{refused}: {error}");
        }
        assert_eq!(*hits.lock().unwrap(), 0);
        // A header value with a line break in it (a router's service name) is never sent.
        let headers = [("SOAPAction", "\"x\"\r\nX-Injected: 1")];
        assert!(fetch(&url, Some((b"", &headers)), Duration::from_secs(1), Reach::Lan).is_err());
        assert_eq!(*hits.lock().unwrap(), 0);
    }

    /// An HTTPS server on localhost with a certificate of its own; returns its URL and that certificate.
    fn https_server(answer: &'static [u8]) -> (String, rustls::pki_types::CertificateDer<'static>, tempfile::TempDir) {
        use rustls::pki_types::pem::PemObject;
        let dir = tempfile::tempdir().unwrap();
        // Not a relay's: those do not say where they are, and a website's must.
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let made = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap().self_signed(&pair).unwrap();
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
    fn https_answers_are_checked_against_trusted_certificates() {
        let (url, cert, _dir) = https_server(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n84.15.1.2");
        assert_eq!(fetch_trusting(&url, None, Duration::from_secs(2), Reach::Web, || trusting(&cert)).unwrap(), "84.15.1.2");
        // The system's authorities know nothing of it.
        let error = fetch(&url, None, Duration::from_secs(2), Reach::Web).unwrap_err().to_string();
        assert!(error.contains("certificate"), "{error}");
    }

    #[test]
    fn a_download_is_whole_or_refused() {
        let time = Duration::from_secs(2);
        let get = |answer: &'static [u8], max| {
            let (url, cert, _dir) = https_server(answer);
            let shown = std::cell::Cell::new(0);
            let file = download_trusting(&url, max, time, &|percent| shown.set(percent), || trusting(&cert));
            file.map(|file| (file, shown.get())).map_err(|e| e.to_string())
        };
        let (file, _) = get(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x00\xff", 4).unwrap();
        assert_eq!(file, b"\x1f\x8b\x00\xff");
        for (answer, why) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345".as_slice(), "too large"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n12", "broke off"),
            (b"HTTP/1.1 200 OK\r\n\r\n1234", "how long"),
            (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "404"),
        ] {
            let error = get(answer, 4).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        let long: &'static [u8] = Vec::leak([b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n".as_slice(), &[7; 300_000]].concat());
        assert_eq!(get(long, 300_000).unwrap(), (vec![7; 300_000], 100));

        let (url, _cert, _dir) = https_server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1");
        assert!(download(&url, 4, time, &|_| ()).unwrap_err().contains("certificate"));
        assert!(download(&url.replace("https", "http"), 4, time, &|_| ()).unwrap_err().contains("HTTPS"));
    }

    #[test]
    fn the_router_answers_everything_and_the_web_confirms_it() {
        let router = Router::start("84.15.1.2");
        let address = find_address_with(7777, || router.discover(), || Some("84.15.1.2".into()), || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(address.forwarded && address.lease == LEASE && address.gateway.is_some());
        assert!(address.confirmed && address.mismatch.is_none());
        assert!(address.notes.is_empty(), "{:?}", address.notes);
        // Without the web, the router's word alone is not confirmed.
        let address = find_address_with(7777, || router.discover(), || None, || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(!address.confirmed);
    }

    #[test]
    fn a_router_the_web_contradicts_is_not_believed() {
        // Something on the network answering as the router, with an address of its choosing.
        let router = Router::start("203.0.114.66");
        let address = find_address_with(7777, || router.discover(), || Some("84.15.1.2".into()), || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(!address.confirmed);
        assert_eq!(address.mismatch, Some(("203.0.114.66".to_string(), "84.15.1.2".to_string())));
        assert!(address.notes.iter().any(|n| n.contains("203.0.114.66") && n.contains("posing as your router")));
    }

    #[test]
    fn only_the_computer_s_own_router_may_answer() {
        let router = Router::start("84.15.1.2");
        // Answers from 127.0.0.1, while the computer's router is 127.0.0.2: ignored.
        assert!(Gateway::discover_from(Duration::from_millis(300), &router.ssdp, &|ip| ip == IpAddr::from([127, 0, 0, 2])).is_none());

        let with_gateway = RouterCheck { gateway: Some(Ipv4Addr::new(192, 168, 1, 1)), local: Some(Ipv4Addr::new(192, 168, 1, 20)) };
        assert!(with_gateway.allows("192.168.1.1".parse().unwrap()));
        for other in ["192.168.1.50", "192.168.1.20", "10.0.0.1", "8.8.8.8", "fe80::1"] {
            assert!(!with_gateway.allows(other.parse().unwrap()), "{other}");
        }
        let without = RouterCheck { gateway: None, local: Some(Ipv4Addr::new(192, 168, 1, 20)) };
        assert!(without.allows("192.168.1.1".parse().unwrap()) && without.allows("192.168.1.254".parse().unwrap()));
        for other in ["192.168.2.1", "10.0.0.1", "8.8.8.8", "127.0.0.1", "::1"] {
            assert!(!without.allows(other.parse().unwrap()), "{other}");
        }
        let nothing_known = RouterCheck::default();
        assert!(nothing_known.allows("10.1.2.3".parse().unwrap()) && nothing_known.allows("169.254.0.1".parse().unwrap()));
        assert!(!nothing_known.allows("84.15.1.2".parse().unwrap()));
    }

    #[test]
    fn the_default_gateway_is_read_from_the_routing_table() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                     eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        let expected = Ipv4Addr::from(0x0101A8C0u32.to_ne_bytes());
        assert_eq!(parse_default_gateway(table), Some(expected));
        if cfg!(target_endian = "little") {
            assert_eq!(expected, Ipv4Addr::new(192, 168, 1, 1));
        }
        assert_eq!(parse_default_gateway("Iface\tDestination\tGateway\tFlags\neth0\t0001A8C0\t00000000\t0001\n"), None);
        assert_eq!(parse_default_gateway(""), None);
        assert_eq!(parse_default_gateway("x\neth0 00000000 zz 0003\n"), None);
    }

    #[test]
    fn thousands_of_answers_cannot_stall_discovery() {
        // A listener that accepts and never answers: every fetch from it waits for its timeout.
        let tarpit = TcpListener::bind("127.0.0.1:0").unwrap();
        let tarpit_port = tarpit.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in tarpit.incoming() {
                held.push(stream);
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ssdp = udp.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let Ok((_, from)) = udp.recv_from(&mut buffer) else { return };
            for i in 0..5000 {
                let answer = format!("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{tarpit_port}/d{i}.xml\r\n\r\n");
                let _ = udp.send_to(answer.as_bytes(), from);
            }
        });
        let started = Instant::now();
        let timeout = Duration::from_millis(1500);
        assert!(Gateway::discover_from(timeout, &ssdp, &|_| true).is_none());
        assert!(started.elapsed() < timeout + Duration::from_millis(500), "{:?}", started.elapsed());
    }

    #[test]
    fn search_keeps_one_location_per_sender_and_a_few_in_all() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ssdp = udp.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let Ok((_, from)) = udp.recv_from(&mut buffer) else { return };
            for i in 0..100 {
                // From ten senders (127.0.0.1 to .10), ten answers each.
                let sender = UdpSocket::bind(format!("127.0.0.{}:0", 1 + i % 10)).unwrap();
                let answer = format!("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.{}:1/d{i}.xml\r\n\r\n", 1 + i % 10);
                let _ = sender.send_to(answer.as_bytes(), from);
            }
        });
        let found = search(Instant::now() + Duration::from_millis(500), &ssdp, &|_| true);
        assert_eq!(found.len(), MAX_CANDIDATES, "{found:?}");
        let hosts: Vec<_> = found.iter().map(|l| Link::parse(l).unwrap().host).collect();
        assert!(hosts.iter().enumerate().all(|(i, h)| !hosts[..i].contains(h)), "{hosts:?}");
    }

    #[test]
    fn without_a_router_the_web_tells_the_address_and_the_port_is_forwarded_by_hand() {
        let address = find_address_with(7777, || None, || Some("84.15.1.2".into()), || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(!address.forwarded);
        assert!(address.notes[0].contains("did not answer"));
        assert!(address.notes[1].contains("Forward TCP port 7777 on your router to 192.168.1.20"));
    }

    #[test]
    fn a_router_that_will_not_forward_says_why() {
        let router = Router::start("84.15.1.2");
        router.state.lock().unwrap().refuse = vec![None];
        let address = find_address_with(7777, || router.discover(), || None, || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(address.notes.iter().any(|n| n.contains("Could not open port 7777") && n.contains("718")));
        assert!(address.notes.iter().any(|n| n.contains("Forward TCP port 7777")));
    }

    #[test]
    fn a_router_without_a_public_address_is_reported() {
        let router = Router::start("100.64.3.4");
        let address = find_address_with(7777, || router.discover(), || Some("84.15.1.2".into()), || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(address.notes.iter().any(|n| n.contains("100.64.3.4, is not a public one")));
    }

    #[test]
    fn with_nothing_found_the_local_address_is_used_for_your_own_network() {
        let address = find_address_with(7777, || None, || None, || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("192.168.1.20"));
        assert!(address.notes.iter().any(|n| n.contains("only people on your own network")));
    }

    #[test]
    fn the_local_address_is_one_of_this_computer_s() {
        if let Some(local) = local_address() {
            let ip: IpAddr = local.parse().unwrap();
            assert!(!ip.is_loopback());
            assert!(std::net::TcpListener::bind((ip, 0)).is_ok());
        }
    }
}
