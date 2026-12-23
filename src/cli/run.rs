//! `chatty chat`: connecting, and staying connected until you leave.

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::app::ChatApp;
use crate::client::{Client, LoginError, LoginFailure, Options, Security, Target};
use crate::crypto::{Identity, PublicIdentity};
use crate::files::{FileInbox, InboxLimits, SentLately};
use crate::hardening::harden_process;
use crate::hosting::Address;
use crate::invite::Invite;
use crate::keystore::{KeyStore, Relay};
use crate::logging::Log;
use crate::mesh::{self, Mesh, MeshConfig};
use crate::screen::{notice, PlainScreen, Screen, SimpleScreen};
use crate::server::{OnRefused, RelayConfig};
use crate::tls::{certificate_fingerprint, ensure_certificate, server_config};
use crate::{tor, tor_bundle, window};

use super::*;

/// Seconds between tries, while the relay's host has not let you in yet.
pub(super) const WAIT_TO_BE_LET_IN: Duration = Duration::from_secs(5);

/// Where received files are saved: a folder of Chatty's own in your Downloads, if you have one.
pub(super) fn downloads_folder(home: &Path) -> PathBuf {
    let downloads = user_home().join("Downloads");
    if downloads.is_dir() {
        downloads.join("chatty")
    } else {
        home.join("received")
    }
}

pub(super) fn cmd_chat(args: &ChatArgs, store: &Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Result<()> {
    let set_up_now = identity.is_some();
    let full_screen = !args.simple && pages_fit();
    let identity = match identity {
        Some(identity) => identity,
        None if full_screen && store.exists() => match unlock_page(store)? {
            Some(identity) => identity,
            None => return Ok(()),
        },
        None => unlock(store, false)?,
    };
    if args.host.is_none() && !set_up_now && full_screen && store.direct()?.is_none() && store.relay()?.is_none() {
        // the first run was left before its end: go on from there
        match first_run(store, Some(identity))? {
            Some(identity) => return cmd_chat(args, store, Some(identity)),
            None => return Ok(()),
        }
    }
    if let (None, Some(own)) = (&args.host, store.direct()?) {
        if args.port.is_some() || args.fingerprint.is_some() {
            return fail("--port and --fingerprint need a HOST; without one, you chat without a relay ('chatty direct')");
        }
        return runtime()?.block_on(chat_direct(own, store.clone(), identity, args.max_file_size * (1 << 20), args.simple));
    }
    window::release(); // from here on, there may be something to say or ask first
    if full_screen && !set_up_now {
        warn_if_unanchored(store);
    }
    if args.host.is_none() && store.relay()?.is_none() && interactive() {
        println!("You have no relay yet: the server you and your friends chat through.");
        choose_relay(store)?;
    }
    let mut target = chat_destination(args, store)?;
    let mut here = if args.host.is_none() { own_relay(store, &store.home.join("relay"))? } else { None };
    let mut address = None;
    if let Some(own) = here.clone().filter(found_by_itself) {
        // set up by 'chatty host': its address may have changed
        let (name, found) = recheck_address(store, &own, own.port)?;
        target.host = name.clone();
        here = Some(Relay::new(&name, own.port, own.fingerprint).map_err(CliError::Message)?);
        address = Some(found);
    }
    let max_file_size = args.max_file_size * (1 << 20);
    runtime()?.block_on(chat(target, store.clone(), identity, max_file_size, here, address, args.simple))
}

/// Where to chat: as given, else your saved relay. Always TLS: pinned to a
/// fingerprint if there is one, else checked by the system's certificate authorities.
pub(super) fn chat_destination(args: &ChatArgs, store: &KeyStore) -> Result<Target> {
    let relay = match &args.host {
        None => {
            if args.port.is_some() || args.fingerprint.is_some() {
                return fail("--port and --fingerprint need a HOST; without one, your saved relay is used");
            }
            match store.relay()? {
                // trusted: from your signed store
                Some(relay) => relay,
                None => {
                    return fail(
                        "no relay saved yet. Add a friend's invite with 'chatty add <code>', or give one: 'chatty relay HOST' or 'chatty chat HOST'",
                    )
                }
            }
        }
        Some(host) => Relay::new(host, args.port.unwrap_or(DEFAULT_PORT), args.fingerprint).map_err(CliError::Message)?,
    };
    let security = match relay.fingerprint {
        Some(pin) => Security::Pinned(pin),
        None => Security::System,
    };
    let mut target = Target::new(&relay.host, relay.port, security);
    // trusted: from your signed store, so nobody can quietly turn it off
    if let Some(setting) = store.tor()? {
        target.proxy = Some(setting.socks);
        target.timeout = tor::CONNECT_TIMEOUT;
    }
    Ok(target)
}

/// What to do about a failed login, when there is something to do.
pub fn login_advice(error: &LoginError) -> &'static str {
    match error.kind {
        LoginFailure::ConnectionRefused => "Is the relay running? Nothing answers on that port; ask the relay's host.",
        LoginFailure::PinMismatch => {
            "If the relay's host tells you they replaced its certificate, ask them for their new invite code and add it \
             with 'chatty add <code>'. Otherwise do not connect: someone may be posing as the relay."
        }
        LoginFailure::UnknownCertificate => {
            "No certificate authority vouches for this relay's certificate. A Chatty relay makes its own: add the host's \
             invite code with 'chatty add <code>', or pass the fingerprint 'chatty serve' printed: chatty chat HOST --fingerprint F"
        }
        LoginFailure::NotMember => {
            "The relay lets in only the contacts of the friend who runs it. Send them your invite code (below); once they \
             have added it, try again."
        }
        LoginFailure::Other => "",
    }
}

/// The app for a person at a terminal (or the simple screen, if asked for);
/// plain lines for pipes and scripts.
pub(super) fn open_screen(simple: bool, title: &str) -> (Arc<dyn Screen>, Option<Arc<ChatApp>>) {
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb");
    if terminal && !simple {
        let app = Arc::new(ChatApp::new(title));
        return (app.clone(), Some(app));
    }
    if terminal {
        if let Ok(screen) = SimpleScreen::new() {
            return (Arc::new(screen), None);
        }
    }
    (Arc::new(PlainScreen::default()), None)
}

/// What your relay (or inbox), running in this chat, tells `told`: who it turned away, and its log.
pub(super) fn watch_relay(told: &Arc<RelayNotices>, me: &str, own_key: PublicIdentity) -> (OnRefused, Log) {
    let (knocks, logged, own_name) = (told.clone(), told.clone(), me.to_owned());
    let knocked: OnRefused = Arc::new(move |username: &str, key: PublicIdentity| {
        if username != own_name && key != own_key {
            // not you, turned away while your list is untrusted
            knocks.knock(username, key);
        }
    });
    (knocked, Arc::new(move |level, text: &str| logged.log(level, text)))
}

/// Your contacts' inboxes, re-read on every access. Fails closed, as [`LiveContacts`] does.
pub(super) struct LiveInboxes(Arc<KeyStore>);

impl mesh::Inboxes for LiveInboxes {
    fn all(&self) -> std::collections::BTreeMap<String, Relay> {
        self.0.inboxes().unwrap_or_default()
    }
}

/// Chat without a relay: run your inbox behind Tor, and link up with each friend online.
pub(super) async fn chat_direct(own: Relay, store: Arc<KeyStore>, identity: Arc<Identity>, max_file_size: u64, simple: bool) -> Result<()> {
    let (screen, app) = open_screen(simple, &format!("Chatty · {} · direct, over Tor", store.username()?));
    // The window is there at once, and says what it waits for; the other screens say it in words.
    let doing: Box<dyn Fn(&str) + Send + Sync> = match app.clone() {
        Some(app) => {
            app.start();
            Box::new(move |what| app.set_connection(what))
        }
        None => Box::new(|what| println!("{what}...")),
    };
    let result = chat_direct_on(&screen, app, own, store, identity, max_file_size, &*doing).await;
    if result.is_err() {
        screen.close().await; // before saying why
    }
    result
}

pub(super) async fn chat_direct_on(
    screen: &Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    own: Relay,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    max_file_size: u64,
    doing: &(dyn Fn(&str) + Send + Sync),
) -> Result<()> {
    let me = store.username()?;
    if tor_bundle::outdated() {
        doing("Getting the new Tor");
        let got = tokio::task::spawn_blocking(|| tor_bundle::get(&|_| {})).await;
        if let Ok(Err(e)) = got {
            screen.show(notice(&e));
        }
    }
    doing("Starting Tor");
    harden_process(); // before the inbox's private key is read
    let directory = store.home.join(INBOX_DIR);
    let (cert, key) = ensure_certificate(&directory, &own.host)?;
    if Some(certificate_fingerprint(&cert)?) != own.fingerprint {
        return fail(
            "your inbox's certificate is not the one in your invite code; make it again: chatty direct off, then chatty direct on",
        );
    }
    let notices = Arc::new(RelayNotices::new(screen.clone()));
    let (knocked, log) = watch_relay(&notices, &me, *identity.public());
    let mut config = RelayConfig::new(&own.host, Some(server_config(&cert, &key)?), log.clone());
    config.members = Some(Arc::new(LiveMembers { store: store.clone(), log: log.clone() }));
    config.on_refused = Some(knocked);
    let mut inbox = mesh::Inbox::start(config, &me, 0).await.map_err(|e| CliError::Message(e.to_string()))?;
    let service = match run_onion_service(&directory, &own.host, own.port, inbox.tor_port(), true, log).await {
        Ok(service) => service,
        Err(e) => {
            inbox.stop().await;
            return Err(e);
        }
    };
    let listener = Arc::new(TerminalListener::new(screen.clone(), store.clone()));
    let (folder, saves) = (downloads_folder(&store.home), listener.clone());
    let history = SentLately::default(); // one for every link, so that a new one starts no new hour
    let config = MeshConfig {
        username: me.clone(),
        identity,
        contacts: Arc::new(LiveContacts(store.clone())),
        inboxes: Arc::new(LiveInboxes(store.clone())),
        listener,
        files: Arc::new(move || {
            let limits = InboxLimits { max_size: max_file_size, ..InboxLimits::default() };
            Some(FileInbox::new(folder.clone(), saves.clone(), limits).counting_in(history.clone()))
        }),
        options: Options::default(),
        timing: mesh::Timing::default(),
        own,
        proxy: service.socks.expect("asked for"),
    };
    let mesh = Mesh::start(config, inbox).await.map_err(|e| CliError::Message(e.message))?;
    let watching = tokio::spawn(tell_who_is_online(mesh.watch_linked(), screen.clone(), app.clone()));
    let mut hello = vec![
        format!("chatting without a relay, over Tor, as {me}. Tor can take a few minutes to connect you with friends who are online"),
        "friends can reach you while this chat is open. When someone with your invite code connects, you are asked here to let them in"
            .into(),
    ];
    if app.is_some() {
        hello.extend(unanchored(&store)); // the command line said it before, but not the pages
    }
    chat_until_done(screen.clone(), app, Connection::Direct(mesh), &store, max_file_size, hello, Some(notices)).await;
    watching.abort();
    drop(service); // and its Tor
    Ok(())
}

/// Follow who is online: the app marks them in its list; the other screens get a line.
pub(super) async fn tell_who_is_online(mut linked: watch::Receiver<BTreeSet<String>>, screen: Arc<dyn Screen>, app: Option<Arc<ChatApp>>) {
    let mut before = BTreeSet::new();
    loop {
        let now = linked.borrow_and_update().clone();
        match &app {
            Some(app) => app.redraw(),
            None => {
                now.difference(&before).for_each(|name| screen.show(notice(&format!("{name} is online"))));
                before.difference(&now).for_each(|name| screen.show(notice(&format!("{name} went offline"))));
            }
        }
        before = now;
        if linked.changed().await.is_err() {
            return;
        }
    }
}

pub(super) async fn chat(
    target: Target,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    max_file_size: u64,
    here: Option<Relay>,
    address: Option<Address>,
    simple: bool,
) -> Result<()> {
    let me = store.username()?;
    let title = format!("Chatty · {me} · relay {}:{}{}", target.host, target.port, if here.is_some() { " (on this computer)" } else { "" });
    let (screen, app) = open_screen(simple, &title);
    let mut notices = None;
    let mut relay = None;
    let mut renewing = None;
    if let Some(own) = &here {
        let told = Arc::new(RelayNotices::new(screen.clone()));
        let (knocked, log) = watch_relay(&told, &me, *identity.public());
        relay = start_relay_here(&store, own, Some(knocked), log.clone()).await?;
        if relay.is_some() {
            notices = Some(told); // else another relay serves the port: nobody knocks here
        }
        if let Some(address) = address.clone().filter(|a| a.lease > 0) {
            renewing = Some(tokio::spawn(keep_forwarding(address, own.port, log)));
        }
    }
    let listener = Arc::new(TerminalListener::new(screen.clone(), store.clone()));
    let result = async {
        let client = connect(&target, &store, &identity, &listener, max_file_size, here.as_ref()).await?;
        let mut hello = vec![format!("connected to {}:{} as {me}", target.host, target.port)];
        if notices.is_some() {
            hello.push(
                "your relay runs in this chat: friends can chat while it is open. When a friend with your invite code connects, you are asked here to let them in"
                    .into(),
            );
        }
        chat_until_done(screen.clone(), app, Connection::Relay(client), &store, max_file_size, hello, notices).await;
        Ok(())
    }
    .await;
    if let Some(renewing) = renewing {
        renewing.abort();
    }
    if let Some((mut relay, service)) = relay {
        relay.stop().await;
        drop(service); // and its Tor
        if let (Some(address), Some(own)) = (address, here) {
            let _ = tokio::task::spawn_blocking(move || close_port(address, own.port)).await;
        }
    }
    result
}

/// Log in, explaining what went wrong. At a terminal, wait while the relay's
/// host has not let you in yet, and offer to try again after anything else
/// (say, once your friend has started the relay).
pub(super) async fn connect(
    target: &Target,
    store: &Arc<KeyStore>,
    identity: &Arc<Identity>,
    listener: &Arc<TerminalListener>,
    max_file_size: u64,
    here: Option<&Relay>,
) -> Result<Client> {
    let mut waiting = false;
    loop {
        let dial = match here {
            // your own relay, on this computer: no trip through the router
            Some(own) => {
                let mut dial = Target::new("127.0.0.1", own.port, Security::Pinned(own.fingerprint.expect("own relays are pinned")));
                dial.name = Some(own.host.clone());
                dial
            }
            None => target.clone(),
        };
        let limits = InboxLimits { max_size: max_file_size, ..InboxLimits::default() };
        let inbox = FileInbox::new(downloads_folder(&store.home), listener.clone(), limits);
        let contacts = Arc::new(LiveContacts(store.clone()));
        let result =
            Client::connect(&store.username()?, identity.clone(), contacts, listener.clone(), Some(inbox), Options::default(), &dial).await;
        let error = match result {
            Ok(client) => {
                if waiting {
                    println!("You are in.");
                }
                return Ok(client);
            }
            Err(error) => error,
        };
        if error.kind == LoginFailure::NotMember && interactive() {
            if !waiting {
                println!("{}", waiting_to_be_let_in(store));
                waiting = true;
            }
            tokio::time::sleep(WAIT_TO_BE_LET_IN).await;
            continue;
        }
        let mut advice = login_advice(&error).to_owned();
        if error.kind == LoginFailure::NotMember {
            let code = store.public_key().and_then(|key| Ok(Invite::new(&store.username()?, key, store.relay()?).encode()));
            advice.push('\n');
            advice.push_str(&code.unwrap_or_else(|_| "None".into()));
        }
        let message = if advice.is_empty() { error.message.clone() } else { format!("{}\n{advice}", error.message) };
        if !interactive() {
            return fail(message);
        }
        eprintln!("{message}\n");
        if !tokio::task::spawn_blocking(|| confirm_default_yes("Try again?")).await.unwrap_or(false) {
            return fail("not connected");
        }
    }
}

pub(super) fn waiting_to_be_let_in(store: &KeyStore) -> String {
    let fingerprint = store.public_key().map(|k| k.fingerprint()).unwrap_or_else(|_| "None".into());
    let code = store
        .public_key()
        .and_then(|key| Ok(Invite::new(&store.username()?, key, store.relay()?).encode()))
        .unwrap_or_else(|_| "None".into());
    format!(
        "The relay's host has not let you in yet. Their chat asks them to: call them, and read\n\
         your safety numbers to each other. Yours: {fingerprint}\n\
         If their relay does not run in their chat, send them your invite code instead:\n\
         {code}\n\
         Waiting for them... (Ctrl-C to stop)"
    )
}

pub(super) async fn chat_until_done(
    screen: Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    connection: Connection,
    store: &Arc<KeyStore>,
    max_file_size: u64,
    hello: Vec<String>,
    notices: Option<Arc<RelayNotices>>,
) {
    let state = Arc::new(ChatState {
        store: store.clone(),
        current: Mutex::new(None),
        requests: notices.as_ref().map(|n| n.requests.clone()),
        linked: match &connection {
            Connection::Relay(_) => None,
            Connection::Direct(mesh) => Some(mesh.watch_linked()),
        },
    });
    let mut shell = ChatShell::new(connection.messenger(), state.clone(), screen.clone(), max_file_size).for_app(app.is_some());
    if let Some(app) = &app {
        app.attach(state);
        app.set_connection("connected");
        if let Some(risk) = crate::locked::swap_risk() {
            screen.show(notice(&format!("WARNING: {risk}"))); // said as Chatty started, but hidden by the pages since
        }
    }
    for line in hello {
        screen.show(notice(&line));
    }
    if matches!(connection, Connection::Direct(_)) {
        if let Some(text) = without_inbox(store) {
            screen.show(notice(&text));
        }
    }
    shell.greet();
    let noticing = tokio::spawn(tell_what_was_noticed(screen.clone(), store.clone()));
    converse(&screen, &mut shell, &connection).await;
    noticing.abort();
    shell.close().await;
    connection.close().await;
    screen.close().await;
}

/// Show what was noticed: about your files when they were read, and by the
/// watchdog about this computer's devices.
pub(super) async fn tell_what_was_noticed(screen: Arc<dyn Screen>, store: Arc<KeyStore>) {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    loop {
        every.tick().await;
        let warnings = store.take_warnings().into_iter().map(|warning| format!("WARNING: {warning}"));
        for text in warnings.chain(crate::hardware::take_notices()) {
            screen.show(notice(&text));
        }
    }
}

/// Handle what you type until you leave, or until the connection ends.
pub(super) async fn converse(screen: &Arc<dyn Screen>, shell: &mut ChatShell, connection: &Connection) {
    loop {
        let line = tokio::select! {
            line = screen.read_line(shell.prompt()) => line,
            _ = connection.closed() => {
                screen.connection_lost().await;
                return;
            }
        };
        match line {
            Some(line) if shell.handle_line(&line).await => {}
            _ => return,
        }
    }
}
