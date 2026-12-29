// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty chat`: connecting, and staying connected until you leave.

use std::collections::BTreeSet;
use std::future::Future;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::{watch, Notify};

use crate::app::{ChatApp, Check, Wish};
use crate::client::Options;
use crate::crypto::{Helper, Identity, PublicIdentity, Signer};
use crate::files::{FileInbox, InboxLimits, Prepares, PreparesHere, Saves, SentLately};
use crate::hardening::harden_process;
use crate::keystore::{KeyStore, Relay};
use crate::layers::{self, Shown};
use crate::logging::{Level, Log};
use crate::mesh::{self, Mesh, MeshConfig};
use crate::profiles::{self, Open};
use crate::screen::{notice, BoxFuture, PlainScreen, Screen, SimpleScreen};
use crate::server::RelayConfig;
use crate::tls::{certificate_fingerprint, ensure_certificate, server_config};
use crate::tor::{OnionService, Place};
use crate::tor_bundle;

use super::*;

/// How long Tor goes on after your chat, if a friend was online: the goodbye,
/// and what confirms their last messages, are still on their way through it.
const GOODBYE: Duration = Duration::from_secs(2);

/// Where received files are saved: a folder of Chatty's own in your Downloads, if you have one.
/// A profile but the default one keeps them in its own folder: together they would show its friends beside yours.
pub(super) fn downloads_folder(home: &Path) -> PathBuf {
    if profiles::is_profile(home) {
        return home.join("received");
    }
    let downloads = user_home().join("Downloads");
    if downloads.is_dir() {
        downloads.join("chatty")
    } else {
        home.join("received")
    }
}

pub(super) fn cmd_chat(args: &ChatArgs, store: &Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Result<()> {
    if windowed() && !store.exists() && store.can_create().is_ok() {
        return cmd_setup(store); // (its pages lead back here)
    }
    let mut identity = identity;
    if let Some(ready) = in_window(|window| before_chat_in(window, store, identity.take(), args.offline)) {
        let Some((identity, open)) = ready? else { return Ok(()) };
        let own = store.direct()?.ok_or_else(|| CliError::Message("you have no address on Tor yet".into()))?;
        return run_chat(own, store, identity, args, open);
    }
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
    if !set_up_now && full_screen && store.direct()?.is_none() {
        // the first run was left before its end, or you come from a relay: go on from there
        return match first_run(store, Some(identity), vec![])? {
            Some(identity) => cmd_chat(args, store, Some(identity)),
            None => Ok(()),
        };
    }
    let open = if args.offline { None } else { Some(go_online_beside(store)?) };
    let own = match store.direct()? {
        Some(own) => own,
        None => {
            if store.relay()?.is_some() {
                println!("Chatty has no relays any more: it connects you and your friends directly, over Tor.");
            }
            if !interactive() {
                return fail("you have no address on Tor yet. Make it first: chatty direct on");
            }
            go_direct(store)?;
            show_invite(store)?;
            store.direct()?.expect("just made")
        }
    };
    run_chat(own, store, identity, args, open)
}

fn run_chat(own: Relay, store: &Arc<KeyStore>, identity: Arc<Identity>, args: &ChatArgs, open: Option<Open>) -> Result<()> {
    let runtime = runtime()?;
    let ended = runtime.block_on(chat_direct(own, store.clone(), identity, args, open));
    // (something may still wait for a part of Chatty that stands still)
    runtime.shutdown_timeout(Duration::from_secs(5));
    ended
}

/// The app for a person at a terminal (or the simple screen, if asked for);
/// plain lines for pipes and scripts.
///
/// The last says whether that is Chatty's own window, where there is one.
pub(super) fn open_screen(simple: bool, title: &str) -> (Arc<dyn Screen>, Option<Arc<ChatApp>>, bool) {
    if let Some(window) = crate::ui::open() {
        let app = Arc::new(ChatApp::in_window(title, window));
        return (app.clone(), Some(app), true);
    }
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb");
    if terminal && !simple {
        let app = Arc::new(ChatApp::new(title));
        return (app.clone(), Some(app), false);
    }
    if terminal {
        return (Arc::new(SimpleScreen::default()), None, false);
    }
    (Arc::new(PlainScreen::default()), None, false)
}

/// What a locked window asks: whether a passphrase opens the keys of who is chatting, `me`,
/// and nobody else's that were put in their place. `store` gives a store of its own for it:
/// the one in use is left alone. `opened` gets it with the identity, before both are gone again.
pub(super) fn opens_for(
    store: impl Fn() -> Arc<KeyStore> + Send + Sync + 'static,
    me: PublicIdentity,
    opened: impl Fn(&Arc<KeyStore>, &Identity) -> std::result::Result<(), String> + Send + Sync + 'static,
) -> Check {
    Arc::new(move |typed| {
        let store = store();
        let identity = open_own(&store, &typed, &me)?;
        opened(&store, &identity)
    })
}

/// Unlock `store`, if it still has the keys of who is chatting, `me`.
pub(super) fn open_own(store: &KeyStore, typed: &Typed, me: &PublicIdentity) -> std::result::Result<Arc<Identity>, String> {
    let identity = typed.open(store, |passphrase| store.unlock(passphrase)).map_err(|e| e.to_string())?;
    if identity.public() != me {
        return Err("The keys on this computer are not the ones this chat runs with any more.".into());
    }
    Ok(identity)
}

/// Lock the window when the watchdog finds a spy tool that leaves Chatty alone, instead of closing
/// Chatty. Until the tool is closed no passphrase opens it: keys are not unlocked next to one.
fn lock_for_tools(app: Arc<ChatApp>) -> crate::integrity::OnLock {
    crate::integrity::on_lock(move |findings| {
        app.lock(&format!("{}. Close it, then type your passphrase.", crate::protocol::printable(&findings.to_string(), 300)))
    })
}

/// Lock the window when the computer sleeps, you lock it, or another user is in front.
fn lock_with_the_computer(app: &Arc<ChatApp>) -> Result<crate::triggers::Locks> {
    let app = Arc::downgrade(app);
    crate::triggers::lock_with(move |why| {
        let within = std::time::Duration::from_millis(500);
        app.upgrade().is_some_and(|app| matches!(app.lock_now(&why.to_string(), within), crate::app::Answer::Locked))
    })
    .map_err(CliError::Message)
}

/// Your contacts' inboxes, re-read on every access. Fails closed, as [`LiveContacts`] does.
pub(super) struct LiveInboxes(Arc<KeyStore>);

impl mesh::Inboxes for LiveInboxes {
    fn all(&self) -> std::collections::BTreeMap<String, Relay> {
        self.0.inboxes().unwrap_or_default()
    }
}

/// Do at the start all that a chat needs your identity key for, then wipe that key. What signs from then on is a
/// helper key, for a day. Fails if anything still holds the identity key: no chat runs beside it.
pub(super) fn helper_for(store: &KeyStore, identity: Arc<Identity>) -> Result<Signer> {
    let signer = Signer::new(Helper::new(&identity, SystemTime::now()));
    if !signer.counts(SystemTime::now()) {
        return fail("the clock of this computer is not set. Set the date and the time, then start Chatty again");
    }
    store.invite()?; // makes your key for finding friends, if you have none yet
    if store.protection().is_ok_and(|known| !known.own_tor) {
        let _ = tor_bundle::locate(); // (Tor's start says what is wrong with it)
        remember_own_tor(store);
    }
    store.drop_private_key();
    match Arc::into_inner(identity) {
        Some(identity) => drop(identity),
        None => return fail("could not wipe your identity key from memory, so no chat was started. Please report this"),
    }
    Ok(signer)
}

/// Chat: run your inbox behind Tor, and link up with each friend online.
/// `open` tells your other profiles that you are online. None: you appear offline.
pub(super) async fn chat_direct(
    own: Relay,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    args: &ChatArgs,
    open: Option<Open>,
) -> Result<()> {
    // (also if setup has only just made this home)
    let _in_use = crate::wipe::InUse::share(&store.home).ok().flatten();
    harden_process();
    let (screen, app, window) = open_screen(args.simple, &format!("Chatty · {} · over Tor", store.username()?));
    let result = chat_on(&screen, app.clone(), window, own, store, identity, args, open).await;
    if result.is_err() {
        screen.close().await; // before saying why
    }
    match app.and_then(|app| app.failure()) {
        Some(why) if result.is_ok() => fail(why),
        _ => result,
    }
}

#[allow(clippy::too_many_arguments)]
async fn chat_on(
    screen: &Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    window: bool,
    own: Relay,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    args: &ChatArgs,
    open: Option<Open>,
) -> Result<()> {
    if let Some(app) = &app {
        app.unseal(&identity).map_err(|e| CliError::Message(e.to_string()))?;
    }
    let signer = Arc::new(helper_for(&store, identity)?);
    let renewed = Arc::new(Notify::new());
    if let Some(app) = &app {
        // (the check is kept in the window: it must not keep the window)
        let (home, signing, tell, shown) = (store.home.clone(), signer.clone(), renewed.clone(), Arc::downgrade(app));
        let opened = move |_: &Arc<KeyStore>, identity: &Identity| {
            signing.renew(Helper::new(identity, SystemTime::now())).map_err(|e| e.to_string())?;
            tell.notify_one();
            shown.upgrade().map_or(Ok(()), |app| app.unseal(identity).map_err(|e| e.to_string()))
        };
        app.open_with(opens_for(move || Arc::new(KeyStore::new(&home)), *signer.public(), opened));
        app.erase_with(Arc::new(panic_erase(store.home.clone())));
        app.look_after_itself(store.protection()?);
    }
    let mut locks = None; // for as long as there is a window
                          // The window is there at once, and says what it waits for; the other screens say it in words.
    let doing: Box<dyn Fn(&str) + Send + Sync> = match app.clone() {
        Some(app) => {
            app.start();
            locks = Some((lock_for_tools(app.clone()), lock_with_the_computer(&app)?));
            Box::new(move |what| app.set_connection(what))
        }
        None => Box::new(|what| println!("{what}...")),
    };
    let result = chat_direct_on(screen, app, window, own, store, (signer, renewed), args.max_file_size * (1 << 20), open, &*doing).await;
    drop(locks);
    result
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn chat_direct_on(
    screen: &Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    window: bool,
    own: Relay,
    store: Arc<KeyStore>,
    (signer, renewed): (Arc<Signer>, Arc<Notify>),
    max_file_size: u64,
    open: Option<Open>,
    doing: &(dyn Fn(&str) + Send + Sync),
) -> Result<()> {
    let me = store.username()?;
    if tor_bundle::outdated() {
        doing("Getting the new Tor");
        let got = tokio::task::spawn_blocking(|| tor_bundle::get(&|_| {}));
        if let Some(Ok(Err(e))) = unless_left(app.as_deref(), got).await {
            screen.show(notice(&e));
        }
    }
    if unless_left(app.as_deref(), std::future::ready(())).await.is_none() {
        screen.close().await;
        return Ok(());
    }
    doing("Starting Tor");
    let directory = store.home.join(INBOX_DIR);
    let (cert, key) = ensure_certificate(&directory, &own.host)?;
    if Some(certificate_fingerprint(&cert)?) != own.fingerprint {
        return fail(
            "your inbox's certificate is not the one in your invite code; put the inbox folder in your Chatty home back from a backup, or remove it for a new address",
        );
    }
    let notices = Arc::new(InboxNotices::new(screen.clone()));
    let log: Log = {
        let notices = notices.clone();
        Arc::new(move |level, text: &str| notices.log(level, text))
    };
    let folder = downloads_folder(&store.home);
    let parts = Parts::find(&store, &folder)?;
    let mut inbox = run_inbox(parts.network, &directory, &cert, &key, &own, &me, &signer, &store, &log).await?;
    let (tor_place, access) = (inbox.tor_place().clone(), live_access(store.clone()));
    let starting = async {
        match &open {
            Some(_) => run_onion_service(&directory, &own.host, own.port, tor_place.clone(), access, log.clone()).await,
            None => run_unpublished(&directory, access, log.clone()).await,
        }
    };
    let service = match unless_left(app.as_deref(), starting).await {
        Some(Ok(service)) => service,
        // You closed Chatty: nobody is to see you online any more.
        None => {
            crate::tor::stop_all();
            screen.close().await;
            inbox.stop().await;
            return Ok(());
        }
        Some(Err(e)) => {
            inbox.stop().await;
            return Err(e);
        }
    };
    let listener = Arc::new(TerminalListener::new(screen.clone(), store.clone()));
    let (saves, receives) = (parts.saves, listener.clone());
    let history = SentLately::default(); // one for every link, so that a new one starts no new hour
    if let Some(app) = &app {
        let history = history.clone();
        app.when_locked(Arc::new(move |locked| history.lock().unwrap_or_else(|e| e.into_inner()).set_locked(locked)));
    }
    let config = MeshConfig {
        username: me.clone(),
        identity: signer.clone(),
        contacts: Arc::new(LiveContacts(store.clone())),
        inboxes: Arc::new(LiveInboxes(store.clone())),
        listener,
        files: Arc::new(move || {
            let limits = InboxLimits { max_size: max_file_size, ..InboxLimits::default() };
            let inbox = match &saves {
                Some(saves) => FileInbox::saving(saves.clone(), receives.clone(), limits),
                None => FileInbox::new(folder.clone(), receives.clone(), limits),
            };
            Some(inbox.counting_in(history.clone()))
        }),
        options: Options::default(),
        timing: mesh::Timing::default(),
        own: own.clone(),
        proxy: service.socks.clone().expect("asked for"),
    };
    let online = open.is_some();
    let starting = async {
        if online {
            Mesh::start(config, inbox).await
        } else {
            Mesh::start_hidden(config, inbox).await
        }
    };
    let Some(mesh) = unless_left(app.as_deref(), starting).await else {
        screen.close().await;
        end(Some(service)).await;
        return Ok(());
    };
    let mesh = mesh.map_err(|e| CliError::Message(e.message))?;
    look_again_with(&service, &mesh);
    let agreed = online && company(&store)?.is_some(); // you were asked then
    let presence = Arc::new(Presence {
        store: store.clone(),
        own,
        tor_place,
        log,
        mesh: mesh.clone(),
        app: app.clone(),
        window,
        signer: signer.clone(),
        agreed,
        ran_out: AtomicBool::new(false),
        running: tokio::sync::Mutex::new(Running { service: Some(service), open }),
    });
    let following = tokio::spawn(follow_settings(store.clone(), app.clone()));
    let daily = tokio::spawn(once_a_day(
        signer,
        renewed,
        SystemTime::now,
        Daily { screen: screen.clone(), app: app.clone(), window, mesh: mesh.clone(), presence: presence.clone() },
    ));
    let watching = tokio::spawn(tell_who_is_online(mesh.watch_linked(), screen.clone(), app.clone()));
    let hello = if window { window_hello(&store) } else { hello(&store, &me, online, app.is_some()) };
    let friends_here = tokio::select! {
        friends_here = chat_until_done(screen.clone(), app, window, mesh, &store, max_file_size, hello, presence.clone(), (parts.prepares, parts.chosen)) => friends_here,
        why = parts.over => {
            return fail(format!("{why}, so all of Chatty has ended. Open it again to chat"));
        }
    };
    watching.abort();
    daily.abort();
    following.abort();
    if friends_here {
        tokio::time::sleep(GOODBYE).await;
    }
    presence.running.lock().await.service = None; // and its Tor
    Ok(())
}

/// What a chat in a terminal begins with. `app`: on its full screen.
fn hello(store: &KeyStore, me: &str, online: bool, app: bool) -> Vec<String> {
    let mut hello = vec![
        format!("chatting over Tor as {me}. Tor can take a few minutes to connect you with friends who are online"),
        if online { "friends can reach you while this chat is open, once you have added each other's invite codes" } else { HIDDEN }.into(),
    ];
    if app {
        hello.extend(unanchored(store)); // the command line said it before, but not the pages
    }
    hello.extend(tor_bundle::note());
    hello.extend(old_variables(|name| std::env::var_os(name).is_some()));
    let shown = match app {
        true => Shown::Window,
        false if interactive() => Shown::Lines,
        false => Shown::Nowhere,
    };
    hello.push(layers::line(&layers::all(store, shown)));
    hello
}

/// What only a warning says, and what came of moving your profiles: all else is in Chatty's own window, on its pages.
pub(super) fn window_hello(store: &KeyStore) -> Vec<String> {
    let unanchored = unanchored(store).map(|text| text.trim_start_matches("warning: ").to_owned());
    unanchored.into_iter().chain(tor_bundle::note()).map(|text| format!("WARNING: {text}")).chain(moved()).collect()
}

/// What only the launcher can do for a window's buttons.
fn launches() -> Option<Arc<dyn Launches>> {
    #[cfg(any(target_os = "linux", windows))]
    return crate::parts::launcher().map(|launcher| launcher as Arc<dyn Launches>);
    #[cfg(not(any(target_os = "linux", windows)))]
    None
}

#[cfg(any(target_os = "linux", windows))]
impl Launches for crate::parts::launcher::Launcher {
    fn guard(&self, on: bool) -> std::result::Result<bool, String> {
        self.guard(on)
    }

    fn open_profile(&self, name: &str, new: bool) -> std::result::Result<(), String> {
        self.open_profile(name, new)
    }
}

/// The files that you agreed to in Chatty's own window.
#[cfg(any(target_os = "linux", windows))]
pub(super) type ChosenFiles = tokio::sync::mpsc::Receiver<crate::parts::files::Chosen>;
#[cfg(not(any(target_os = "linux", windows)))]
pub(super) type ChosenFiles = tokio::sync::mpsc::Receiver<std::convert::Infallible>;

/// The other parts of a chat, where there are any (see [`crate::parts`]).
struct Parts {
    /// What runs your inbox, and speaks to your friends'. None: this process.
    #[cfg(any(target_os = "linux", windows))]
    network: Option<(crate::parts::channel::Channel, Arc<crate::parts::launcher::Launcher>, crate::parts::Over)>,
    #[cfg(not(any(target_os = "linux", windows)))]
    network: Option<()>,
    /// Where received files are written. None: by this process.
    saves: Option<Arc<dyn Saves>>,
    prepares: Arc<dyn Prepares>,
    /// None without a window of Chatty's own.
    chosen: Option<ChosenFiles>,
    /// Ends once the chat can't go on without one of them, and says why.
    over: BoxFuture<'static, &'static str>,
}

impl Parts {
    /// This process gives up all that it needs no more, once the others are there to do it.
    fn find(store: &KeyStore, downloads: &Path) -> Result<Parts> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(others) = crate::parts::take() {
            let (over, launcher) = (crate::parts::Over::default(), others.launcher);
            let home = std::path::absolute(&store.home)?;
            let files = crate::parts::files::Files::start(others.files, launcher.clone(), &home, downloads, over.clone());
            let files = Arc::new(files.map_err(CliError::Message)?);
            keep_only_the_keys(&launcher, store, home).map_err(CliError::Message)?;
            let ended = over.clone();
            return Ok(Parts {
                network: Some((others.network, launcher, over)),
                saves: Some(files.clone()),
                chosen: files.chosen(),
                prepares: files,
                over: Box::pin(async move { ended.wait().await }),
            });
        }
        #[cfg(any(target_os = "linux", windows))]
        if crate::hardening::has_starter() {
            return fail("the other parts of Chatty were not started, so there is no chat");
        }
        let _ = (store, downloads);
        Ok(Parts { network: None, saves: None, prepares: Arc::new(PreparesHere), chosen: None, over: Box::pin(std::future::pending()) })
    }
}

/// Tell the launcher what holds for this chat, and leave the rest to it: from here on this process has your keys
/// and your Chatty folder, and can reach no network, no program, and no other file. (On Windows only programs are out
/// of its reach: see `crate::sandbox::windows`.)
#[cfg(any(target_os = "linux", windows))]
fn keep_only_the_keys(
    launcher: &Arc<crate::parts::launcher::Launcher>,
    store: &KeyStore,
    home: PathBuf,
) -> std::result::Result<(), String> {
    use crate::sandbox::{enter, Allowed, Part};
    let bridges = crate::bridges::Bridges::find(&home.join(INBOX_DIR));
    let begin = crate::parts::wire::Begin {
        bridges: bridges.map(|bridges| bridges.map_or_else(String::new, |bridges| bridges.text())),
        own_tor: store.protection().is_ok_and(|known| known.own_tor),
        looks: crate::integrity::watching_others(),
        home: home.clone(),
    };
    let pids = launcher.begin(begin)?;
    crate::integrity::launcher_erases();
    launcher.erase_on_debugger(store.erase().map_err(|e| e.to_string())?);
    for (part, pid) in [Part::Launcher, Part::Network, Part::Files].into_iter().zip(pids).chain([(Part::KeyHolder, std::process::id())]) {
        crate::sandbox::watch(part, pid);
    }
    // (what asks the list of users once, while that is still allowed)
    super::ask::user_home();
    enter(Part::KeyHolder, &Allowed { home: Some(home), downloads: None })
}

/// Start your inbox: in the part of Chatty that speaks to the network, where there is one, and else here.
#[allow(clippy::too_many_arguments)]
async fn run_inbox(
    #[cfg(any(target_os = "linux", windows))] network: Option<(
        crate::parts::channel::Channel,
        Arc<crate::parts::launcher::Launcher>,
        crate::parts::Over,
    )>,
    #[cfg(not(any(target_os = "linux", windows)))] _: Option<()>,
    directory: &Path,
    cert: &Path,
    key: &Path,
    own: &Relay,
    me: &str,
    identity: &Arc<Signer>,
    store: &Arc<KeyStore>,
    log: &Log,
) -> Result<mesh::Inbox> {
    let place = Place::inbox_in(directory).map_err(CliError::Message)?;
    let members = Arc::new(LiveMembers { store: store.clone(), log: log.clone() });
    #[cfg(any(target_os = "linux", windows))]
    if let Some((network, launcher, over)) = network {
        let inbox = crate::parts::network::Inbox {
            host: own.host.clone(),
            username: me.to_owned(),
            certificate: std::fs::read(cert)?,
            key: zeroize::Zeroizing::new(std::fs::read(key)?),
            identity: identity.clone(),
            members,
            log: log.clone(),
        };
        return crate::parts::network::Network::start(network, launcher, inbox, place, over).await.map_err(CliError::Message);
    }
    let mut config = RelayConfig::new(&own.host, identity.clone(), Some(server_config(cert, key)?), log.clone());
    config.members = Some(members);
    mesh::Inbox::start_at(config, me, 0, place).await.map_err(|e| CliError::Message(e.to_string()))
}

/// What appearing offline means, said each time you start to.
const HIDDEN: &str = "you appear offline: nobody can reach you, and nobody is contacted until you write to them. \
                      Those you write to see you, until you leave or type /offline again. /online shows you to all";

const HIDDEN_IN_WINDOW: &str = "you appear offline: nobody can reach you, and nobody is contacted until you write to them. \
                                Those you write to see you";

/// The Tor of your chat, and whether your inbox is published: `/offline` and `/online` change it.
struct Presence {
    store: Arc<KeyStore>,
    own: Relay,
    /// Where your inbox takes connections from Tor.
    tor_place: Place,
    log: Log,
    mesh: Mesh,
    app: Option<Arc<ChatApp>>,
    /// Chatty's own window, which has a switch in place of the commands.
    window: bool,
    signer: Arc<Signer>,
    /// You know that another profile is online beside this one.
    agreed: bool,
    /// You were online when your helper key ran out.
    ran_out: AtomicBool,
    running: tokio::sync::Mutex<Running>,
}

struct Running {
    /// None if it did not start.
    service: Option<OnionService>,
    /// None while you appear offline.
    open: Option<Open>,
}

impl Presence {
    /// How to try again, where there are commands.
    fn again(&self, command: &str) -> String {
        if self.window {
            String::new()
        } else {
            format!(". Try again: {command}")
        }
    }

    /// Tor cannot be told to take back an onion service that it was started with: it ends, and with it
    /// every connection to you, and one without the service takes its place.
    async fn hide(&self) -> Result<String> {
        let mut running = self.running.lock().await;
        let (was_online, friends_here) = (!self.mesh.is_hidden(), !self.mesh.linked().is_empty());
        self.mesh.appear(false, None).await;
        if !was_online && running.service.is_some() {
            return Ok("you still appear offline, and are not connected to anybody now".into());
        }
        if let Some(app) = &self.app {
            app.set_connection(crate::app::HIDDEN);
        }
        if friends_here {
            tokio::time::sleep(GOODBYE).await;
        }
        end(running.service.take()).await;
        running.open = None;
        let service = run_unpublished(&self.store.home.join(INBOX_DIR), live_access(self.store.clone()), self.log.clone()).await;
        let service = service
            .map_err(|e| CliError::Message(format!("you appear offline, but cannot reach anybody: {e}{}", self.again("/offline"))))?;
        look_again_with(&service, &self.mesh);
        self.mesh.appear(false, service.socks.clone()).await;
        running.service = Some(service);
        Ok(if self.window { HIDDEN_IN_WINDOW } else { HIDDEN }.into())
    }

    async fn show(&self) -> Result<String> {
        let mut running = self.running.lock().await;
        if !self.mesh.is_hidden() {
            return Ok(if self.window { "you are online already" } else { "you are online already. To appear offline: /offline" }.into());
        }
        if !self.signer.counts(SystemTime::now()) {
            return fail("you still appear offline: your passphrase is needed again. Leave, and start Chatty again");
        }
        let open = Open::tell(&self.store.home)?; // before looking, as at the start
        if let Some(why) = company(&self.store)?.filter(|_| !self.agreed) {
            return fail(format!("you still appear offline: {why}. Close it first"));
        }
        end(running.service.take()).await;
        let directory = self.store.home.join(INBOX_DIR);
        let access = live_access(self.store.clone());
        let service = run_onion_service(&directory, &self.own.host, self.own.port, self.tor_place.clone(), access, self.log.clone()).await;
        let service = service.map_err(|e| CliError::Message(format!("you still appear offline: {e}{}", self.again("/online"))))?;
        look_again_with(&service, &self.mesh);
        self.mesh.appear(true, service.socks.clone()).await;
        *running = Running { service: Some(service), open: Some(open) };
        if let Some(app) = &self.app {
            app.set_connection(crate::app::CONNECTED);
        }
        Ok("you are online: friends can reach you in a minute or so".into())
    }
}

/// How long before a helper key runs out you are told, and then asked.
const TELL_BEFORE: Duration = Duration::from_secs(60 * 60);
const ASK_BEFORE: Duration = Duration::from_secs(10 * 60);
/// The state of the connection once it has run out.
const RAN_OUT: &str = "offline until you type your passphrase";
/// A computer that slept wakes up to another time: look at the clock this often.
const LOOK_EVERY: Duration = Duration::from_secs(20);

/// What is left of the helper key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Left {
    Enough,
    AnHour,
    Minutes,
    Nothing,
}

pub(super) fn left_of(signer: &Signer, now: SystemTime) -> Left {
    let left = signer.expires().duration_since(now).unwrap_or_default();
    match () {
        () if !signer.counts(now) => Left::Nothing,
        () if left <= ASK_BEFORE => Left::Minutes,
        () if left <= TELL_BEFORE => Left::AnHour,
        () => Left::Enough,
    }
}

/// What is done as the helper key runs out.
pub(super) trait RunsOut: Send + Sync {
    fn tell(&self, left: Left) -> BoxFuture<'_, ()>;
    /// You typed your passphrase, after it had run out.
    fn go_on(&self) -> BoxFuture<'_, ()>;
}

/// Ask for your passphrase before the helper key runs out, once for each key. Without it friends no longer
/// see you from then on, until you type it.
pub(super) async fn once_a_day(signer: Arc<Signer>, renewed: Arc<Notify>, now: impl Fn() -> SystemTime, does: impl RunsOut) {
    let mut told = Left::Enough;
    loop {
        let left = left_of(&signer, now());
        if left < told {
            if told == Left::Nothing {
                does.go_on().await;
            }
            told = Left::Enough;
        }
        if left > told {
            does.tell(left).await;
            told = left;
        }
        tokio::select! {
            () = renewed.notified() => {}
            () = tokio::time::sleep(LOOK_EVERY) => {}
        }
    }
}

struct Daily {
    screen: Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    window: bool,
    mesh: Mesh,
    presence: Arc<Presence>,
}

impl RunsOut for Daily {
    fn tell(&self, left: Left) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            match (left, &self.app) {
                (Left::Enough, _) => {}
                (Left::AnHour, Some(_)) if self.window => self.screen.show(notice(
                    "within the hour Chatty asks for your passphrase again, as it does once a day. To get it done now, lock Chatty, then type it",
                )),
                (Left::AnHour, Some(_)) => self.screen.show(notice(
                    "within the hour Chatty asks for your passphrase again, as it does once a day. To get it done now: /lock, then type it",
                )),
                (Left::Minutes, Some(app)) => {
                    app.lock("Once a day Chatty needs your passphrase again. Without it, you go offline.");
                }
                (Left::AnHour, None) => self.screen.show(notice(
                    "Chatty needs your passphrase again once a day. Within the hour you go offline: leave with /quit, and start Chatty again",
                )),
                (Left::Minutes, None) => {
                    self.screen.show(notice("in a few minutes you go offline: leave with /quit, and start Chatty again"))
                }
                (Left::Nothing, app) => {
                    if let Some(app) = app {
                        app.set_connection(RAN_OUT); // (it takes a while until Tor has ended)
                        app.lock("You are offline now, as Chatty needs your passphrase again once a day. Type it to go online.");
                    }
                    self.presence.run_out().await;
                    if app.is_none() {
                        self.screen.show(notice(
                            "you are offline now, as Chatty needs your passphrase again once a day: leave with /quit, and start it again",
                        ));
                    }
                }
            }
        })
    }

    fn go_on(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(said) = self.presence.back().await {
                self.screen.show(notice(&said));
            }
            self.mesh.look_again();
        })
    }
}

/// Whenever this Tor starts again, for as long as it is kept, look for your friends again.
fn look_again_with(service: &OnionService, mesh: &Mesh) {
    let (mut restarts, mesh) = (service.restarts.clone(), mesh.clone());
    tokio::spawn(async move {
        while restarts.changed().await.is_ok() {
            mesh.look_again();
        }
    });
}

/// End a Tor, which waits for it.
async fn end(service: Option<OnionService>) {
    let _ = tokio::task::spawn_blocking(move || drop(service)).await;
}

impl Presence {
    /// Your helper key has run out: end every connection, and be found by nobody.
    async fn run_out(&self) {
        self.ran_out.store(!self.mesh.is_hidden(), Ordering::SeqCst);
        if let Err(e) = self.hide().await {
            (self.log)(Level::Warning, &e.to_string());
        }
        if let Some(app) = &self.app {
            app.set_connection(RAN_OUT);
        }
    }

    /// There is a new one: be as you were. What to say of it, if anything.
    async fn back(&self) -> Option<String> {
        if self.ran_out.swap(false, Ordering::SeqCst) {
            return Some(self.show().await.unwrap_or_else(|e| e.to_string()));
        }
        if let Some(app) = &self.app {
            app.set_connection(crate::app::HIDDEN);
        }
        None
    }
}

impl Appear for Presence {
    fn appear(&self, online: bool) -> crate::screen::BoxFuture<'_, std::result::Result<String, String>> {
        Box::pin(async move {
            let done = if online { self.show().await } else { self.hide().await };
            done.map_err(|e| e.to_string())
        })
    }
}

/// 'chatty guard erase', 'cover', 'lock-after' and 'clear-after' in another terminal count for the chat that runs here too.
/// Variables of earlier versions, which any program could set: they count no more, so say where that went.
fn old_variables(set: impl Fn(&str) -> bool) -> Option<String> {
    let old =
        [("CHATTY_COVER", "cover on|off"), ("CHATTY_LOCK_AFTER", "lock-after <minutes>"), ("CHATTY_CLEAR_AFTER", "clear-after <minutes>")];
    let (names, instead): (Vec<_>, Vec<_>) =
        old.iter().filter(|(name, _)| set(name)).map(|(name, now)| (*name, format!("chatty guard {now}"))).unzip();
    (!names.is_empty())
        .then(|| format!("{} no longer change anything. Choose it with your passphrase: {}", names.join(", "), instead.join(", ")))
}

async fn follow_settings(store: Arc<KeyStore>, app: Option<Arc<ChatApp>>) {
    loop {
        if let (Some(app), Ok(chosen)) = (&app, store.protection()) {
            app.look_after_itself(chosen);
        }
        if let Ok(erase) = store.erase() {
            crate::integrity::erase_on_debugger(erase.then(|| store.home.clone()));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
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

/// Chat until you leave. Whether a friend was online then.
#[allow(clippy::too_many_arguments)]
pub(super) async fn chat_until_done(
    screen: Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    window: bool,
    mesh: Mesh,
    store: &Arc<KeyStore>,
    max_file_size: u64,
    hello: Vec<String>,
    presence: Arc<dyn Appear>,
    (prepares, chosen): (Arc<dyn Prepares>, Option<ChosenFiles>),
) -> bool {
    let state = Arc::new(ChatState { store: store.clone(), current: Mutex::new(None), linked: Some(mesh.watch_linked()) });
    let shell = ChatShell::new(Arc::new(mesh.clone()), state.clone(), screen.clone(), max_file_size)
        .for_app(app.is_some())
        .for_window(window)
        .with_launcher(launches())
        .with_guard(follow_guard)
        .with_presence(presence)
        .with_files(prepares);
    if let Some(app) = &app {
        app.attach(state);
        app.set_connection(if mesh.is_hidden() { crate::app::HIDDEN } else { crate::app::CONNECTED });
        if let Some(risk) = crate::locked::swap_risk() {
            screen.show(notice(&format!("WARNING: {risk}"))); // said as Chatty started, but hidden by the pages since
        }
    }
    for line in hello {
        screen.show(notice(&line));
    }
    if let Some(text) = swap_codes_with(store) {
        screen.show(notice(&text));
    }
    shell.greet();
    let noticing = tokio::spawn(tell_what_was_noticed(screen.clone(), store.clone()));
    converse(&screen, app.as_deref(), &shell, mesh.closed(), chosen).await;
    noticing.abort();
    shell.close().await;
    let friends_here = !mesh.linked().is_empty();
    mesh.close().await;
    screen.close().await;
    friends_here
}

/// Show what was noticed: about your files when they were read, and by the
/// watchdog about this computer's devices.
pub(super) async fn tell_what_was_noticed(screen: Arc<dyn Screen>, store: Arc<KeyStore>) {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    loop {
        every.tick().await;
        crate::integrity::still_looking();
        let warnings = store.take_warnings().into_iter().map(|warning| format!("WARNING: {warning}"));
        for text in warnings.chain(crate::hardware::take_notices()) {
            screen.show(notice(&text));
        }
    }
}

/// How long what you asked for last may still take as you leave.
const LAST_THINGS: Duration = Duration::from_secs(3);
/// What Chatty's own window says of all that you ask for once the connection has ended.
const DISCONNECTED: &str = "Chatty is disconnected. Close the window, and open Chatty again.";

/// Do what you ask for until you leave, or until the connection ends.
pub(super) async fn converse(
    screen: &Arc<dyn Screen>,
    app: Option<&ChatApp>,
    shell: &ChatShell,
    closed: impl Future<Output = ()>,
    mut files: Option<ChosenFiles>,
) {
    let mut doing = Doing::new(shell);
    let mut locks = app.filter(|_| shell.window).map(ChatApp::locks);
    let mut closed = std::pin::pin!(closed);
    let left = loop {
        let locked = is_locked(&locks);
        let wish = tokio::select! {
            // (a lock comes before all that you may have asked for)
            biased;
            () = changed(&mut locks) => {
                doing.lock(); // (also as it opens: so none is missed that came and went)
                continue;
            }
            (number, came) = doing.done() => {
                screen.came(number, came);
                continue;
            }
            () = &mut closed => break false,
            wish = screen.next_wish(shell.prompt()) => wish,
            // (one that you agreed to waits as a message does)
            Some(chosen) = next_chosen(&mut files), if !locked => {
                let mut open = locks.clone();
                doing.beside(async move {
                    let _turn = shell.turn.lock().await;
                    if let Some(locks) = &mut open {
                        let _ = locks.wait_for(|locked| !*locked).await;
                    }
                    send_chosen(chosen, app, shell);
                });
                continue;
            }
        };
        match wish {
            Some(Wish::Line(line)) if shell.handle_line(&line).await => {}
            Some(Wish::Act(number, act)) => doing.begin(number, act, is_locked(&locks)),
            Some(Wish::Line(_)) | None => break true,
        }
    };
    if left {
        // What you said just before is still sent, if it can be soon.
        if !doing.is_empty() && !is_locked(&locks) {
            let last = async {
                while !doing.is_empty() {
                    let (number, came) = doing.done().await;
                    screen.came(number, came);
                }
            };
            let _ = tokio::time::timeout(LAST_THINGS, last).await;
        }
        return;
    }
    // Nothing more can be done: messages go back into the box, and a file that you still choose is not sent.
    let numbers: Vec<u32> = doing.numbers().collect();
    drop(doing);
    shell.lock();
    numbers.into_iter().for_each(|number| screen.came(number, crate::app::Came::Refused(DISCONNECTED.into())));
    let mut lost = std::pin::pin!(screen.connection_lost());
    loop {
        tokio::select! {
            () = &mut lost => return,
            Some(_) = next_chosen(&mut files) => shell.say("not sent: Chatty is disconnected"),
        }
    }
}

type Locks = Option<watch::Receiver<bool>>;

/// Do this, but no longer than until you leave: None then.
pub(super) async fn unless_left<T>(app: Option<&ChatApp>, work: impl Future<Output = T>) -> Option<T> {
    let Some(app) = app else { return Some(work.await) };
    tokio::select! {
        biased;
        () = app.left() => None,
        done = work => Some(done),
    }
}

/// Wait until Chatty locks or opens.
async fn changed(locks: &mut Locks) {
    if let Some(locks) = locks {
        if locks.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending().await
}

fn is_locked(locks: &Locks) -> bool {
    locks.as_ref().is_some_and(|locks| *locks.borrow())
}

/// None once no more can come.
#[cfg(any(target_os = "linux", windows))]
async fn next_chosen(files: &mut Option<ChosenFiles>) -> Option<crate::parts::files::Chosen> {
    files.as_mut()?.recv().await
}

#[cfg(any(target_os = "linux", windows))]
fn send_chosen(chosen: crate::parts::files::Chosen, app: Option<&ChatApp>, shell: &ChatShell) {
    let crate::parts::files::Chosen { chat, file, as_is } = chosen;
    shell.send_chosen(app.and_then(|app| app.chat_numbered(chat)), file.map_err(|e| e.to_string()), as_is);
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn next_chosen(files: &mut Option<ChosenFiles>) -> Option<std::convert::Infallible> {
    files.as_mut()?.recv().await
}

#[cfg(not(any(target_os = "linux", windows)))]
fn send_chosen(chosen: std::convert::Infallible, _: Option<&ChatApp>, _: &ChatShell) {
    match chosen {}
}
