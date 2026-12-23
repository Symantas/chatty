//! Hosting a relay: `chatty host`, `chatty serve`, and the one that runs in your chat.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::client::Contacts;
use crate::crypto::PublicIdentity;
use crate::hardening::harden_process;
use crate::hosting::{self, Address};
use crate::invite::Invite;
use crate::keystore::{make_private_dir, KeyStore, KeyStoreError, Relay};
use crate::logging::{self, Level, Log};
use crate::protocol::{self, valid_username};
use crate::screen::{notice, Screen};
use crate::server::{OnRefused, RelayConfig, RelayServer};
use crate::tls::{
    certificate_fingerprint, ensure_certificate, format_fingerprint, holds_certificate, prepare_relay_directory, server_config,
};
use crate::tor;

use super::*;

pub fn describe_relay(relay: &Relay) -> String {
    match &relay.fingerprint {
        None => format!("{relay} (certificate checked by your system's certificate authorities)"),
        Some(fingerprint) => format!("{relay} (certificate {})", format_fingerprint(fingerprint)),
    }
}

/// The command that saves `relay`, for people to copy.
pub fn relay_command(relay: &Relay) -> String {
    let pin = relay.fingerprint.as_ref().map(|f| format!(" --fingerprint {}", format_fingerprint(f))).unwrap_or_default();
    format!("chatty relay {} --port {}{pin}", relay.host, relay.port)
}

/// Read a relay allowlist: a JSON object of `{"username": "<hex public key>"}`.
pub fn load_members(path: &Path) -> Result<HashMap<String, PublicIdentity>> {
    let text = std::fs::read(path).map_err(|e| CliError::Message(format!("cannot read members file: {e}")))?;
    let data = crate::json::parse(&text).map_err(|e| CliError::Message(format!("cannot read members file: {e}")))?;
    let Some(entries) = data.as_object() else {
        return fail("members file must be a JSON object of username -> public key");
    };
    let mut members = HashMap::new();
    for (name, key) in entries {
        if !valid_username(name) {
            return fail(format!("members file: bad entry '{name}': username: invalid"));
        }
        let key = key
            .as_str()
            .ok_or_else(|| "expected a hex string".to_owned())
            .and_then(|hex| PublicIdentity::from_hex(hex).map_err(|e| e.to_string()))
            .map_err(|e| CliError::Message(format!("members file: bad entry '{name}': {e}")))?;
        members.insert(name.clone(), key);
    }
    Ok(members)
}

/// Make this computer the relay: find its public address (opening the port on
/// the router if it lets us), make the relay's certificate, and save the relay,
/// so that your invite carries it. `store` must be unlocked. Returns what was
/// found too: the port is open now, for the caller to keep open, or to close.
pub(super) fn host_relay(store: &KeyStore, port: u16, directory: Option<&Path>) -> Result<(Relay, Address)> {
    println!("Looking for your address: asking your router (UPnP), then a 'what is my IP' service...");
    let address = hosting::find_address(port);
    show_address(&address, port);
    let Some(public) = address.public.clone() else {
        return fail("could not find this computer's address. Give it yourself: chatty serve --name ADDRESS");
    };
    harden_process(); // before the relay's private key is made
    if directory.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = directory.map(Path::to_owned).unwrap_or_else(|| store.home.join("relay"));
    let (cert, _) = ensure_certificate(&directory, &public)?;
    let relay = Relay::new(&public, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay: {}. Your invite code now includes it.", describe_relay(&relay));
    Ok((relay, address))
}

/// Close the port, if the router opened it for good, and say so if that fails.
/// Asks the router, so it blocks for a moment.
pub(super) fn close_port(address: Address, port: u16) {
    if let Err(e) = hosting::close_port(&address, port) {
        println!("Your router still forwards port {port} to this computer: {e}. You can remove it in your router's settings.");
    }
}

/// Make a Tor onion service in `directory` (or find the one you had: its keys
/// are kept), and a certificate for its address. Tor runs only for a moment.
pub(super) fn make_onion(directory: &Path, port: u16) -> Result<Relay> {
    prepare_relay_directory(directory)?; // before Tor writes anything there
    let service = tor::OnionService::start(directory, port, port, false, logging::silent()).map_err(CliError::Message)?;
    let address = service.address.clone();
    drop(service);
    let (cert, _) = ensure_certificate(directory, &address)?;
    Relay::new(&address, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)
}

/// Make this computer the relay, as a Tor onion service: friends reach it at
/// a `.onion` address through Tor, so it has no IP address to learn, and
/// nothing is opened on the router. `store` must be unlocked.
pub(super) fn host_onion_relay(store: &KeyStore, port: u16, directory: Option<&Path>) -> Result<Relay> {
    harden_process(); // before the relay's private keys are made
    if directory.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = directory.map(Path::to_owned).unwrap_or_else(|| store.home.join("relay"));
    println!("Setting up your relay as a Tor onion service (Tor runs for a moment to make its address)...");
    let relay = make_onion(&directory, port)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay: {}. Your invite code now includes it.", describe_relay(&relay));
    println!(
        "It has no IP address: nobody with your invite code learns yours, and nothing is opened on your router. \
         Friends reach it through Tor, so they need Tor too ('chatty tor on')."
    );
    Ok(relay)
}

pub(super) fn show_address(address: &Address, port: u16) {
    if address.forwarded {
        println!("Your router now forwards port {port} to this computer ({}).", address.local.as_deref().unwrap_or("?"));
    }
    for note in &address.notes {
        // Notes can quote what a device on the local network answered:
        // filtered where they are made, and again here, before the terminal.
        println!("{}", protocol::printable(note, 1000));
    }
    if let Some(public) = &address.public {
        println!("Friends reach you at {public}, port {port}.");
    }
}

/// Your saved relay, if it is the relay on this computer (its certificate is in `directory`).
pub(super) fn own_relay(store: &KeyStore, directory: &Path) -> Result<Option<Relay>> {
    let Some(relay) = store.relay()? else { return Ok(None) };
    let Some(pin) = &relay.fingerprint else { return Ok(None) };
    Ok(holds_certificate(directory, &relay.host, pin)?.then_some(relay))
}

pub(super) fn cmd_host(port: u16, onion: bool, store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    let before = store.relay()?;
    let relay = if onion {
        host_onion_relay(store, port, None)?
    } else {
        let (relay, address) = host_relay(store, port, None)?;
        close_port(address, port); // the relay opens it again when it starts
        relay
    };
    if let Some(before) = before.filter(|b| *b != relay) {
        println!(
            "It replaces your relay before, {}: friends who chat there need your new invite, or: {}",
            describe_relay(&before),
            relay_command(&relay)
        );
    }
    println!("Your invite, with this relay (send it to friends, then compare safety numbers):");
    println!("{}", Invite::new(&store.username()?, *identity.public(), store.relay()?).encode());
    println!(
        "Now run 'chatty': it runs your relay while it is open, and you chat in it. (Or 'chatty serve' for a relay that runs on its own.)"
    );
    Ok(())
}

/// An onion relay can only be reached through Tor: say how, if Tor is off.
pub(super) fn tor_hint(store: &KeyStore, relay: &Relay) -> Result<()> {
    if tor::is_onion(&relay.host) && store.tor()?.is_none() {
        println!("It is a Tor onion service: only Tor reaches it. Install Tor, then run 'chatty tor on'.");
    }
    Ok(())
}

pub(super) fn cmd_relay(args: &RelayArgs, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    let Some(host) = &args.host else {
        match store.relay()? {
            None => println!("No relay saved yet. Add a friend's invite with 'chatty add <code>', or set one with 'chatty relay HOST'."),
            Some(relay) => println!("relay: {}", describe_relay(&relay)),
        }
        return Ok(());
    };
    let relay = Relay::new(host, args.port, args.fingerprint).map_err(CliError::Message)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay is now {}.", describe_relay(&relay));
    tor_hint(store, &relay)
}

pub(super) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

pub(super) fn cmd_serve(args: &ServeArgs, store: &Arc<KeyStore>) -> Result<()> {
    let log = logging::stderr(if args.verbose { Level::Debug } else { Level::Info });
    let mut args = args.clone();
    let (members, operator): (Arc<dyn Contacts>, Option<Arc<KeyStore>>) = match &args.members {
        Some(path) => (Arc::new(load_members(path)?), None),
        None => {
            if !store.exists() {
                store.can_create()?; // only the key is missing: setting up is not the answer
                return fail(format!(
                    "no Chatty identity in {}, so there is no contact list to admit. Run 'chatty setup' first (then you and \
                     your contacts may use the relay), or pass --members FILE",
                    store.home.display()
                ));
            }
            unlock(store, false)?;
            (Arc::new(LiveMembers { store: store.clone(), log: log.clone() }), Some(store.clone()))
        }
    };
    let mut address = None;
    if args.name.is_none() {
        address = serve_here(&mut args, operator.as_deref())?;
    }
    let port = args.port.unwrap_or(DEFAULT_PORT);
    let (tls, fingerprint) = relay_tls(&args, store)?;
    let name = args.name.clone().expect("found above");
    let access = match &args.members {
        None => "for you and your contacts (checked at every login, so 'chatty add' takes effect at once)".to_owned(),
        Some(path) => format!("for {} members from {}", load_members(path)?.len(), path.display()),
    };
    // An onion relay is reached only through its Tor: it listens on this computer alone.
    let onion = tor::is_onion(&name);
    let listen = if onion { "127.0.0.1".to_owned() } else { args.host.clone() };
    let directory = args.dir.clone().unwrap_or_else(|| store.home.join("relay"));
    runtime()?.block_on(async move {
        let mut config = RelayConfig::new(&name, Some(tls), log.clone());
        config.members = Some(members);
        let mut server = RelayServer::start(config, &listen, port).await.map_err(|e| CliError::Message(e.to_string()))?;
        let _service = match onion {
            true => Some(start_onion_service(&mut server, &directory, &name, port, log.clone()).await?),
            false => None,
        };
        let renewing = address.clone().filter(|a| a.lease > 0).map(|a| tokio::spawn(keep_forwarding(a, port, log.clone())));
        println!("Chatty relay {name} on {listen}:{}, TLS, {access}", server.port());
        announce(&Relay::new(&name, server.port(), fingerprint).map_err(CliError::Message)?, operator.as_deref())?;
        if let Some(operator) = &operator {
            operator.drop_private_key(); // from now on the relay only checks the contact list
        }
        asked_to_stop().await;
        println!("\nRelay stopped.");
        if let Some(renewing) = renewing {
            renewing.abort();
        }
        server.stop().await;
        if let Some(address) = address {
            let _ = tokio::task::spawn_blocking(move || close_port(address, port)).await;
        }
        Ok(())
    })
}

/// Wait for Ctrl-C, or for the system to end the program (as when a service is stopped).
pub(super) async fn asked_to_stop() {
    #[cfg(unix)]
    if let Ok(mut ended) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = ended.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Without `--name`: serve as your saved relay on this computer, or set one up now.
///
/// Each time, the router is asked again to forward the port (routers forget
/// that when they restart), and a changed public address is saved and told.
/// Returns what was found, for renewing the port forwarding, and ending it.
pub(super) fn serve_here(args: &mut ServeArgs, operator: Option<&KeyStore>) -> Result<Option<Address>> {
    let Some(operator) = operator.filter(|_| args.tls_cert.is_none()) else {
        return fail("give the address friends connect to with --name (only your own relay, with its own certificate, is found by itself)");
    };
    let directory = args.dir.clone().unwrap_or_else(|| operator.home.join("relay"));
    let relay = match own_relay(operator, &directory) {
        Err(_) if args.onion => None, // whatever is wrong with its certificate: it gets a new one
        relay => relay?,
    };
    // Never go from an onion address to an IP address by accident.
    let was_onion = operator.relay()?.is_some_and(|saved| tor::is_onion(&saved.host)) && directory.join("onion").exists();
    if relay.is_none() && was_onion && !args.onion {
        return fail(
            "your saved relay is an onion service, but its certificate is not in the relay's directory. To set it up again there, add \
             --onion (friends then need your new invite code). To run a relay at your IP address instead: chatty host",
        );
    }
    let set_up = match &relay {
        None => true,
        Some(relay) => args.onion && !tor::is_onion(&relay.host),
    };
    if set_up {
        let port = args.port.or(relay.as_ref().map(|r| r.port)).unwrap_or(DEFAULT_PORT);
        let (relay, address) = if args.onion {
            (host_onion_relay(operator, port, args.dir.as_deref())?, None)
        } else {
            let (relay, address) = host_relay(operator, port, args.dir.as_deref())?;
            (relay, Some(address))
        };
        args.name = Some(relay.host);
        args.port = Some(relay.port);
        return Ok(address);
    }
    let relay = relay.expect("set up above");
    if tor::is_onion(&relay.host) {
        // reached through Tor: no address to find, nothing to open on the router
        args.name = Some(relay.host.clone());
        args.port = Some(args.port.unwrap_or(relay.port));
        return Ok(None);
    }
    let port = args.port.unwrap_or(relay.port);
    args.port = Some(port);
    let (name, address) = recheck_address(operator, &relay, port)?;
    args.name = Some(name);
    Ok(Some(address))
}

/// Whether `relay`'s address is one 'chatty host' found (an IP address on the
/// network), not a name given with 'chatty serve --name' (a domain, or this computer).
pub(super) fn found_by_itself(relay: &Relay) -> bool {
    relay.host.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback())
}

/// Open the port on the router again (routers forget), and follow a changed
/// public address, but only ask about one that nothing vouches for. Returns
/// the relay's name now, and what was found.
pub(super) fn recheck_address(store: &KeyStore, relay: &Relay, port: u16) -> Result<(String, Address)> {
    println!("Checking your address: asking your router (UPnP), then a 'what is my IP' service...");
    let address = hosting::find_address(port);
    show_address(&address, port);
    let name = follow_address(store, relay, port, &address, |question| interactive() && confirm(question).unwrap_or(false))?;
    Ok((name, address))
}

/// Save a changed public address, and return the relay's name now. Anything on
/// your network can answer as the router, so an address that only the router
/// told (or that the web service contradicts) is saved only if you `agree`.
pub(super) fn follow_address(
    store: &KeyStore,
    relay: &Relay,
    port: u16,
    address: &Address,
    agree: impl Fn(&str) -> bool,
) -> Result<String> {
    if let Some(public) = address.public.clone() {
        if public != relay.host && Some(&public) != address.local.as_ref() {
            let question = format!(
                "Your saved address is {}. The new one, {public}, could not be checked: something on your network may have made it up. Use it?",
                relay.host
            );
            if !address.confirmed && !agree(&question) {
                println!("Keeping your saved address, {}. If it has changed, friends cannot reach you: run 'chatty host'.", relay.host);
                return Ok(relay.host.clone());
            }
            let moved = Relay::new(&public, port, relay.fingerprint).map_err(CliError::Message)?;
            store.set_relay(Some(moved.clone()))?;
            println!("Your public address changed from {} to {public}. Friends must set it: {}", relay.host, relay_command(&moved));
            return Ok(public);
        }
    }
    Ok(relay.host.clone())
}

/// The relay's TLS configuration, and the fingerprint friends pin (None: nothing to pin).
pub(super) fn relay_tls(args: &ServeArgs, store: &KeyStore) -> Result<(Arc<rustls::ServerConfig>, Option<[u8; 32]>)> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            harden_process(); // the relay's private key is a secret too
            return Ok((server_config(cert, key)?, None)); // checked by certificate authorities
        }
        (None, None) => {}
        _ => return fail("--tls-cert and --tls-key must be given together"),
    }
    harden_process(); // before the relay's private key is made or read
    if args.dir.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = args.dir.clone().unwrap_or_else(|| store.home.join("relay"));
    let (cert, key) = ensure_certificate(&directory, args.name.as_deref().expect("named"))?;
    Ok((server_config(&cert, &key)?, Some(certificate_fingerprint(&cert)?)))
}

/// Ask the router again, before the port forwarding it made runs out.
pub(super) async fn keep_forwarding(address: Address, port: u16, log: Log) {
    let (Some(gateway), Some(local)) = (address.gateway.clone(), address.local.clone()) else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(u64::from(address.lease / 2).max(60))).await;
        let (gateway, local) = (gateway.clone(), local.clone());
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || gateway.forward(port, &local)).await {
            log(Level::Warning, &format!("could not renew the port forwarding on your router: {e}"));
        }
    }
}

/// Tell the operator how friends use this relay; make it theirs if they have none.
pub(super) fn announce(relay: &Relay, operator: Option<&KeyStore>) -> Result<()> {
    if let Some(fingerprint) = &relay.fingerprint {
        println!("Certificate fingerprint: {}", format_fingerprint(fingerprint));
    }
    println!("Friends can set this relay with: {}", relay_command(relay));
    let Some(operator) = operator else { return Ok(()) };
    match operator.relay()? {
        None => {
            operator.set_relay(Some(relay.clone()))?;
            println!("Saved as your relay: 'chatty' chats on it and 'chatty invite' includes it.");
        }
        Some(current) if current != *relay => {
            println!("Your own relay stays {}; to change it: {}", describe_relay(&current), relay_command(relay));
        }
        Some(_) => {}
    }
    println!("Your invite, with this relay (send it to friends, then compare safety numbers):");
    println!("{}", Invite::new(&operator.username()?, operator.public_key()?, Some(relay.clone())).encode());
    Ok(())
}

/// Put `server` behind its Tor onion service `name`, whose keys are in `directory`.
pub(super) async fn start_onion_service(
    server: &mut RelayServer,
    directory: &Path,
    name: &str,
    port: u16,
    log: Log,
) -> Result<tor::OnionService> {
    let tor_port = server.accept_from_tor().await?;
    run_onion_service(directory, name, port, tor_port, false, log).await
}

/// Start a Tor of Chatty's own for the onion service `name`, whose keys are in
/// `directory`, sending connections to `tor_port` (with `socks`, for reaching others too).
pub(super) async fn run_onion_service(
    directory: &Path,
    name: &str,
    port: u16,
    tor_port: u16,
    socks: bool,
    log: Log,
) -> Result<tor::OnionService> {
    let owned = directory.to_owned();
    let service = tokio::task::spawn_blocking(move || tor::OnionService::start(&owned, port, tor_port, socks, log))
        .await
        .map_err(|e| CliError::Message(e.to_string()))?
        .map_err(CliError::Message)?;
    if service.address != name {
        let again = if socks { "chatty direct off, then chatty direct on" } else { "chatty host --onion" };
        return fail(format!(
            "the onion service's keys are for {}, not {name}; did they change? Set it up again: {again}",
            service.address
        ));
    }
    Ok(service)
}

/// Your relay, running in this chat, and its onion service if it is one.
pub(super) type RelayHere = (RelayServer, Option<tor::OnionService>);

/// Run your relay inside the chat, for you and your contacts, as 'chatty serve' would.
/// None if one runs already (say, 'chatty serve' in another terminal): the chat uses that one.
pub(super) async fn start_relay_here(
    store: &Arc<KeyStore>,
    relay: &Relay,
    on_refused: Option<OnRefused>,
    log: Log,
) -> Result<Option<RelayHere>> {
    harden_process(); // before the relay's private key is read
    let directory = store.home.join("relay");
    let (cert, key) = ensure_certificate(&directory, &relay.host)?;
    if Some(certificate_fingerprint(&cert)?) != relay.fingerprint {
        return fail("the relay certificate in your Chatty home is not the one your relay uses");
    }
    let mut config = RelayConfig::new(&relay.host, Some(server_config(&cert, &key)?), log.clone());
    config.members = Some(Arc::new(LiveMembers { store: store.clone(), log: log.clone() }));
    config.on_refused = on_refused;
    // An onion relay is reached only through its Tor: it listens on this computer alone.
    let onion = tor::is_onion(&relay.host);
    match RelayServer::start(config, if onion { "127.0.0.1" } else { "0.0.0.0" }, relay.port).await {
        Ok(mut server) if onion => {
            let service = start_onion_service(&mut server, &directory, &relay.host, relay.port, log).await;
            match service {
                Ok(service) => Ok(Some((server, Some(service)))),
                Err(e) => {
                    server.stop().await;
                    Err(e)
                }
            }
        }
        Ok(server) => Ok(Some((server, None))),
        Err(e) => {
            println!(
                "Your relay is not started here: port {} is in use ({e}). If 'chatty serve' runs on this computer, the chat uses that one.",
                relay.port
            );
            Ok(None)
        }
    }
}

/// Your relay, running in this chat: who asks to join it, and its warnings.
///
/// A friend who is not your contact yet is turned away by your relay, which
/// has checked that they hold the key they log in with. They are kept in
/// `requests` for /accept, so you never need their invite code: comparing
/// safety numbers is what makes the key trustworthy, as it is for a code.
///
/// Anyone on the internet can knock, as often as they like, so only the
/// latest requests are kept, the same notice is shown at most once a minute,
/// and at most a few a minute of each kind: enough to know, never enough to
/// flood your chat. Requests and warnings are counted apart, so that strangers
/// who knock cannot hide a warning. A friend who waits knocks again every few
/// seconds, which keeps their request among the latest.
pub struct RelayNotices {
    /// username -> the key they proved, oldest first.
    pub requests: Arc<Mutex<Vec<(String, PublicIdentity)>>>,
    screen: Arc<dyn Screen>,
    /// Requests: notice -> when it was last shown.
    pub(super) shown: Mutex<Vec<(String, Instant)>>,
    /// Warnings: the same.
    warned: Mutex<Vec<(String, Instant)>>,
}

impl RelayNotices {
    pub const REPEAT_AFTER: Duration = Duration::from_secs(60);
    pub const MOST_PER_MINUTE: usize = 5;
    pub const MOST_REQUESTS: usize = 200;

    pub fn new(screen: Arc<dyn Screen>) -> RelayNotices {
        RelayNotices { requests: Arc::default(), screen, shown: Mutex::default(), warned: Mutex::default() }
    }

    /// Your relay turned `username` away: not one of your contacts.
    pub fn knock(&self, username: &str, key: PublicIdentity) {
        {
            let mut requests = self.requests.lock().unwrap();
            requests.retain(|(name, _)| name != username);
            requests.push((username.to_owned(), key)); // the latest key they came with
            let extra = requests.len().saturating_sub(Self::MOST_REQUESTS);
            requests.drain(..extra);
        }
        let text = format!("{username} asks to join your relay. Call them, compare safety numbers, and let them in: /accept {username}");
        self.tell(&self.shown, &text, "more people ask to join your relay; not all are shown. /accept lists them");
    }

    /// A record of the relay's log: who comes and goes is the relay's business, not yours.
    pub fn log(&self, level: Level, text: &str) {
        if level < Level::Warning {
            return;
        }
        let text = format!("your relay: {text}");
        let text = if level < Level::Error { text } else { format!("WARNING: {text}") };
        self.tell(&self.warned, &text, "your relay has more warnings; not all are shown");
    }

    /// Show `text`, unless `shown` has it or enough others: then `rest`, once.
    fn tell(&self, shown: &Mutex<Vec<(String, Instant)>>, text: &str, rest: &str) {
        let now = Instant::now();
        let text = {
            let mut shown = shown.lock().unwrap();
            shown.retain(|(_, at)| now.duration_since(*at) < Self::REPEAT_AFTER);
            let text = if shown.len() < Self::MOST_PER_MINUTE { text } else { rest };
            if shown.iter().any(|(seen, _)| seen == text) {
                return;
            }
            shown.push((text.to_owned(), now));
            text
        };
        self.screen.show(notice(text));
    }
}

/// A relay's allowlist: its operator and the operator's verified contacts,
/// re-read at every login, so adding or removing a friend takes effect at once.
///
/// Fails closed: while the store cannot be trusted (tampered with, rolled back,
/// missing), nobody is admitted, the operator included, and the reason is
/// logged. The relay keeps running so that a fixed store (or 'chatty
/// reanchor') brings it back without a restart.
pub struct LiveMembers {
    pub store: Arc<KeyStore>,
    pub log: Log,
}

impl Contacts for LiveMembers {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        let current = (|| -> std::result::Result<_, KeyStoreError> {
            let (contacts, username, key) = (self.store.contacts()?, self.store.username()?, self.store.public_key()?);
            Ok(if name == username { Some(key) } else { contacts.get(name).copied() })
        })();
        current.unwrap_or_else(|e| {
            (self.log)(Level::Error, &format!("admitting nobody: your contact list cannot be trusted: {e}"));
            None
        })
    }
}

pub(super) fn clock() -> String {
    crate::logging::local_time().strftime("%H:%M").to_string()
}
