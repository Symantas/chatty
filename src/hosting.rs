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
//! 3. If the router does not answer (UPnP is off on many routers), or its
//!    address is not a public one (your provider shares one among many
//!    customers, or there is a second router in between), a public "what is my
//!    IP" service over HTTPS. It sees your address, as any website does, and
//!    nothing else. The port must then be forwarded by hand.
//!
//! Whatever a router or service answers is checked (it must be a valid public
//! address) before it is used, and a router may only point us at itself.
//! Everything here blocks: call it from a blocking task.

use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use url::Url;

use crate::protocol::printable;

pub const SSDP_ADDRESS: &str = "239.255.255.250:1900";
const SEARCH_TARGETS: [&str; 2] =
    ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"];
const SERVICES: [&str; 2] = ["urn:schemas-upnp-org:service:WANIPConnection:", "urn:schemas-upnp-org:service:WANPPPConnection:"];
/// IPv4: what routers forward.
pub const WEB_SERVICES: [&str; 2] = ["https://api.ipify.org", "https://ipv4.icanhazip.com"];
/// A router's or service's answer is small; never read more.
const MAX_RESPONSE: u64 = 64 * 1024;
const DESCRIPTION: &str = "Chatty relay";
/// For routers that refuse a forwarding without an end (seconds).
pub const LEASE: u32 = 7 * 24 * 3600;

/// The router did not do what was asked; the message says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpError(pub String);

impl fmt::Display for UpnpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpnpError {}

/// Where friends reach a relay on this computer, and what to tell its operator.
#[derive(Debug, Default)]
pub struct Address {
    /// The address friends dial.
    pub public: Option<String>,
    /// This computer's address in its own network.
    pub local: Option<String>,
    /// The router forwards the port here (UPnP did it).
    pub forwarded: bool,
    /// Seconds the forwarding lasts, if not for good: renew it before then.
    pub lease: u32,
    /// The router that forwards it.
    pub gateway: Option<Gateway>,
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
}

impl Gateway {
    pub fn new(control_url: &str, service: &str, timeout: Duration) -> Gateway {
        Gateway { control_url: control_url.to_owned(), service: service.to_owned(), timeout }
    }

    /// Ask the local network for a router that speaks UPnP; None if none answers in time.
    pub fn discover(timeout: Duration, ssdp: &str) -> Option<Gateway> {
        search(timeout, ssdp).into_iter().find_map(|location| Gateway::from_description(&location, timeout).ok().flatten())
    }

    fn from_description(location: &str, timeout: Duration) -> Result<Option<Gateway>, String> {
        let text = fetch(location, None, timeout).map_err(|e| e.to_string())?;
        let document = roxmltree::Document::parse(&text).map_err(|e| e.to_string())?;
        let base = document
            .descendants()
            .find(|n| n.tag_name().name() == "URLBase")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(location);
        let location_host = Url::parse(location).map_err(|e| e.to_string())?.host_str().map(str::to_owned);
        for service in document.descendants().filter(|n| n.tag_name().name() == "service") {
            let field = |name: &str| {
                service.children().find(|c| c.tag_name().name() == name).and_then(|c| c.text()).map(str::trim).unwrap_or("").to_owned()
            };
            let (kind, control) = (field("serviceType"), field("controlURL"));
            if !SERVICES.iter().any(|s| kind.starts_with(s)) || control.is_empty() {
                continue;
            }
            let Ok(control) = Url::parse(base).and_then(|base| base.join(&control)) else { continue };
            if control.host_str().map(str::to_owned) != location_host {
                continue; // a router may only point at itself
            }
            return Ok(Some(Gateway::new(control.as_str(), &kind, timeout)));
        }
        Ok(None)
    }

    pub fn external_address(&self) -> Result<String, UpnpError> {
        let answer = self.call("GetExternalIPAddress", &[])?;
        answer
            .into_iter()
            .find(|(name, _)| name == "NewExternalIPAddress")
            .map(|(_, value)| value)
            .ok_or_else(|| UpnpError("the router's answer is not valid".into()))
    }

    /// Forward TCP `port` to `to`; returns how long it lasts (0: for good).
    pub fn forward(&self, port: u16, to: &str) -> Result<u32, UpnpError> {
        let mut error = None;
        for lease in [0, LEASE] {
            // some routers only take one or the other
            let (port, lease_text) = (port.to_string(), lease.to_string());
            let arguments = [
                ("NewRemoteHost", ""),
                ("NewExternalPort", port.as_str()),
                ("NewProtocol", "TCP"),
                ("NewInternalPort", port.as_str()),
                ("NewInternalClient", to),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", DESCRIPTION),
                ("NewLeaseDuration", lease_text.as_str()),
            ];
            match self.call("AddPortMapping", &arguments) {
                Ok(_) => return Ok(lease),
                Err(e) => error = Some(e),
            }
        }
        Err(error.expect("tried"))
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
        let answer = match fetch_with(&self.control_url, Some((body.as_bytes(), &headers)), self.timeout, false) {
            Ok(answer) => answer,
            Err(FetchError::Status(code, body)) => {
                // a SOAP fault comes with status 500
                return Err(UpnpError(fault(&body).unwrap_or_else(|| format!("the router answered {code}"))));
            }
            Err(e) => return Err(UpnpError(format!("the router did not answer: {}", printable(&e.to_string(), 200)))),
        };
        let invalid = || UpnpError("the router's answer is not valid".into());
        let document = roxmltree::Document::parse(&answer).map_err(|_| invalid())?;
        let response_tag = format!("{action}Response");
        let Some(response) = document.descendants().find(|n| n.tag_name().name() == response_tag) else {
            return Err(UpnpError(fault(&answer).unwrap_or_else(|| invalid().0)));
        };
        Ok(response
            .children()
            .filter(|c| c.is_element())
            .map(|c| (c.tag_name().name().to_owned(), c.text().unwrap_or("").trim().to_owned()))
            .collect())
    }
}

/// The description URLs of the routers that answer a UPnP search, in the order they answered.
fn search(timeout: Duration, ssdp: &str) -> Vec<String> {
    let mut locations = Vec::new();
    let _ = (|| -> std::io::Result<()> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_multicast_ttl_v4(2)?;
        for target in SEARCH_TARGETS {
            let request = format!("M-SEARCH * HTTP/1.1\r\nHOST: {ssdp}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {target}\r\n\r\n");
            socket.send_to(request.as_bytes(), ssdp)?;
        }
        let deadline = Instant::now() + timeout;
        let mut buffer = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            socket.set_read_timeout(Some(left))?;
            let (size, sender): (usize, SocketAddr) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(_) => return Ok(()), // timed out
            };
            let location = header(&buffer[..size], "location");
            // Only a router's own address: whatever answers must not send us elsewhere.
            if let Some(location) = location {
                if !locations.contains(&location) && points_at(&location, &sender.ip()) {
                    locations.push(location);
                }
            }
        }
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
    Url::parse(url)
        .is_ok_and(|url| url.scheme() == "http" && url.host_str().map(|h| h.trim_matches(['[', ']'])) == Some(host.to_string().as_str()))
}

fn fault(answer: &str) -> Option<String> {
    let document = roxmltree::Document::parse(answer).ok()?;
    let field = |name: &str| document.descendants().find(|n| n.tag_name().name() == name).map(|n| n.text().unwrap_or("").trim().to_owned());
    // Whatever answers on the local network wrote this: never show it raw.
    let code = printable(&field("errorCode")?, 16);
    let reason = field("errorDescription").filter(|d| !d.is_empty()).map_or_else(|| "no reason given".into(), |d| printable(&d, 120));
    Some(format!("the router refused (UPnP error {code}: {reason})"))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[derive(Debug)]
enum FetchError {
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

fn fetch(url: &str, body: Option<(&[u8], &[(&str, &str)])>, timeout: Duration) -> Result<String, FetchError> {
    fetch_with(url, body, timeout, false)
}

/// GET (or POST `body`) `url`, reading at most MAX_RESPONSE bytes. The router
/// is never behind a proxy; the web may be (`via_proxy`: from the environment).
fn fetch_with(url: &str, body: Option<(&[u8], &[(&str, &str)])>, timeout: Duration, via_proxy: bool) -> Result<String, FetchError> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).redirects(0).try_proxy_from_env(via_proxy).build();
    let read = |response: ureq::Response| -> Result<String, FetchError> {
        let mut data = Vec::new();
        response.into_reader().take(MAX_RESPONSE).read_to_end(&mut data).map_err(|e| FetchError::Other(e.to_string()))?;
        String::from_utf8(data).map_err(|_| FetchError::Other("the answer is not text".into()))
    };
    let result = match body {
        None => agent.get(url).call(),
        Some((data, headers)) => {
            let mut request = agent.post(url);
            for (name, value) in headers {
                request = request.set(name, value);
            }
            request.send_bytes(data)
        }
    };
    match result {
        Ok(response) => read(response),
        Err(ureq::Error::Status(code, response)) => Err(FetchError::Status(code, read(response).unwrap_or_default())),
        Err(e) => Err(FetchError::Other(e.to_string())),
    }
}

// --- the web -------------------------------------------------------------------------

/// Your public address as a "what is my IP" service sees it; None if none answers sensibly.
pub fn web_address(services: &[&str], timeout: Duration) -> Option<String> {
    web_address_via(services, timeout, true)
}

/// `via_proxy`: through the proxy the environment names, if any (as browsers do).
fn web_address_via(services: &[&str], timeout: Duration, via_proxy: bool) -> Option<String> {
    services.iter().find_map(|url| {
        let text = fetch_with(url, None, timeout, via_proxy).ok()?;
        let text = text.trim();
        is_public(text).then(|| text.parse::<IpAddr>().ok().map(|ip| ip.to_string())).flatten()
    })
}

// --- all together --------------------------------------------------------------------

/// Where friends on the internet reach a relay on this computer's `port`,
/// with the port forwarded by the router if it lets us.
pub fn find_address(port: u16) -> Address {
    find_address_with(
        port,
        || Gateway::discover(Duration::from_secs(2), SSDP_ADDRESS),
        || web_address(&WEB_SERVICES, Duration::from_secs(5)),
        local_address,
    )
}

pub fn find_address_with(
    port: u16,
    discover: impl FnOnce() -> Option<Gateway>,
    web: impl FnOnce() -> Option<String>,
    local: impl FnOnce() -> Option<String>,
) -> Address {
    let mut address = Address { local: local(), ..Address::default() };
    match discover() {
        None => address.notes.push("Your router did not answer (UPnP is off, or not supported).".into()),
        Some(gateway) => {
            let router = match gateway.external_address() {
                Ok(router) => Some(router),
                Err(e) => {
                    address.notes.push(format!("Could not ask your router for its address: {e}."));
                    None
                }
            };
            match router {
                Some(router) if is_public(&router) => address.public = router.parse::<IpAddr>().ok().map(|ip| ip.to_string()),
                // Shown only as an address we parsed: the router wrote this text.
                Some(router) if router.trim().parse::<IpAddr>().is_err() => {
                    address.notes.push("Your router answered with something that is not an internet address.".into())
                }
                Some(router) => address.notes.push(format!(
                    "Your router's own internet address, {}, is not a public one: your internet provider may share \
                     one address among many customers, or there is a second router in between. Friends on the internet \
                     may not reach you then; ask your provider for a public address, or have a friend with one run the relay.",
                    router.trim().parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_default()
                )),
                None => {}
            }
            if let Some(local) = address.local.clone() {
                match gateway.forward(port, &local) {
                    Ok(lease) => {
                        address.lease = lease;
                        address.forwarded = true;
                        address.gateway = Some(gateway);
                    }
                    Err(e) => address.notes.push(format!("Could not open port {port} on your router: {e}.")),
                }
            }
        }
    }
    if address.public.is_none() {
        address.public = web();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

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

        fn discover(&self) -> Option<Gateway> {
            Gateway::discover(Duration::from_millis(300), &self.ssdp)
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
    fn the_router_forwards_the_relay_s_port_for_good_or_for_a_while() {
        let router = Router::start("84.15.1.2");
        let gateway = router.discover().unwrap();
        assert_eq!(gateway.forward(7777, "192.168.1.20").unwrap(), 0);
        let mapping = router.state.lock().unwrap().mappings[0].clone();
        assert_eq!(mapping["NewExternalPort"], "7777");
        assert_eq!(mapping["NewInternalPort"], "7777");
        assert_eq!(mapping["NewProtocol"], "TCP");
        assert_eq!(mapping["NewInternalClient"], "192.168.1.20");
        assert_eq!(mapping["NewLeaseDuration"], "0");
        assert_eq!(mapping["NewPortMappingDescription"], "Chatty relay");

        router.state.lock().unwrap().refuse = vec![Some(0)];
        assert_eq!(gateway.forward(7777, "192.168.1.20").unwrap(), LEASE);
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
        let fault = fault(&fault_body(718, &format!("{nasty}{}", "x".repeat(10_000)))).unwrap();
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
        assert!(Gateway::discover(Duration::from_millis(200), &address).is_none());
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
        assert_eq!(web_address_via(&[&good], Duration::from_secs(2), false).as_deref(), Some("84.15.1.2"));
        for answer in ["192.168.1.1", "<html>hello</html>", ""] {
            let bad = website(answer);
            assert_eq!(web_address_via(&[&bad], Duration::from_secs(2), false), None);
        }
        let bad = website("10.1.1.1");
        assert_eq!(web_address_via(&[&bad, &good], Duration::from_secs(2), false).as_deref(), Some("84.15.1.2"));
    }

    #[test]
    fn the_router_answers_everything() {
        let router = Router::start("84.15.1.2");
        let address = find_address_with(7777, || router.discover(), || panic!("the web is not asked"), || Some("192.168.1.20".into()));
        assert_eq!(address.public.as_deref(), Some("84.15.1.2"));
        assert!(address.forwarded && address.lease == 0 && address.gateway.is_some());
        assert!(address.notes.is_empty(), "{:?}", address.notes);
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
