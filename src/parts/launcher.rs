// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the launcher does for the others while it waits: whatever takes more rights than they have.
//!
//! It opens the connections that they may have, and the files that you send. For the key holder it also starts
//! the programs that Chatty needs: Tor (with lyrebird, for your bridges) and the one for the clipboard. It asks
//! the OS keyring, looks at your other programs, has Chatty lock when the computer sleeps, and erases your keys when you
//! press the panic key. That is all there is: it is asked for a thing, never told how. Which folder, which bridges and what is erased it was told
//! once, before the key holder heard anything from a friend.
//!
//! The key holder has a link for each kind of thing ([`Lanes`]), so that a slow one holds up no other. It does
//! all this in blocking threads, one for each link, as it has nothing else to do.
//!
//! With a window of Chatty's own ([`OfWindow`]), the launcher opens only the files that you pick or drop there, and only your yes
//! in the window lets the key holder have one ([`picks`]). The key holder names none then, and the clipboard is the window's.

use std::io::{self, ErrorKind};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};

use zeroize::Zeroizing;

#[cfg(windows)]
pub(crate) mod dialog;
pub(crate) mod picks;
pub(crate) mod starts;

pub use picks::Dialogs;

use super::channel::{self, Channel, Handed};
use super::wire::*;
use crate::bridges::Bridges;
use crate::files::{FileError, TOO_SLOW};
use crate::integrity::Finding;
use crate::logging::{Level, Log};
use crate::tor::{OnionService, Place};
use crate::tor_auth::{Access, FindAccess};
use crate::{integrity, keystore, tor, tor_bundle, triggers, vault};

/// How long Tor has to take a connection.
const CONNECT_WITHIN: Duration = Duration::from_secs(5);
/// Opening a file may take so long. (The key holder waits longer for an answer, see [`channel::TRIES`].)
const OPEN_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 });
/// And so many may go on being opened after that.
const MOST_OPENING: usize = 8;
/// How often it is asked before it counts as standing still, where it starts Tor: that may take a minute and a half.
const TRIES_FOR_TOR: u32 = 30;
/// So many things that Tor's keeper says are kept until the key holder asks.
const MOST_SAID: usize = 50;

/// The links between the launcher and the key holder: one end of each.
pub struct Lanes {
    /// For what is done at once.
    pub(super) quick: Channel,
    tor: Channel,
    keyring: Channel,
    clipboard: Channel,
    erase: Channel,
    /// Only the launcher speaks here.
    looks: Channel,
    /// Here only the launcher asks, once there is something to lock (see [`crate::triggers`]).
    locks: Channel,
    /// For the last word of the key holder. It ends with it.
    last: Channel,
    /// For what you have it start with a button. (Windows asks you first, which takes as long as you do.)
    starts: Channel,
    /// Only the launcher speaks here, of each file that you said yes to in the window.
    confirmed: Channel,
}

/// So many are they.
pub(super) const LANES: usize = 10;

/// One end of each, always in the same order.
impl From<[Channel; LANES]> for Lanes {
    fn from([quick, tor, keyring, clipboard, erase, looks, locks, last, starts, confirmed]: [Channel; LANES]) -> Lanes {
        Lanes { quick, tor, keyring, clipboard, erase, looks, locks, last, starts, confirmed }
    }
}

/// The ends for the launcher, and those for the key holder.
pub fn lanes() -> io::Result<(Lanes, Lanes)> {
    let [(a, t), (b, u), (c, v), (d, w)] = [channel::pair()?, channel::pair()?, channel::pair()?, channel::pair()?];
    let [(e, x), (f, y), (g, z), (h, s)] = [channel::pair()?, channel::pair()?, channel::pair()?, channel::pair()?];
    let [(i, q), (j, r)] = [channel::pair()?, channel::pair()?];
    Ok(([a, b, c, d, e, f, g, h, i, j].into(), [t, u, v, w, x, y, z, s, q, r].into()))
}

/// A link on which the key holder asks. None once an answer did not come: a late one would be taken for the next.
struct Lane(Mutex<Option<Channel>>);

impl Lane {
    fn new(channel: Channel) -> Lane {
        Lane(Mutex::new(Some(channel)))
    }

    /// See [`Channel::ask_for`].
    fn ask<Q: Wire, A: Wire>(&self, question: &Q, tries: u32) -> Result<A, String> {
        const ENDED: &str = "the part of Chatty that started it has ended";
        let mut lane = lock(&self.0);
        match lane.as_ref().ok_or(ENDED)?.ask_for(question, tries) {
            Ok(Some(answer)) => return Ok(answer),
            // (nothing was asked: it was too long)
            Err(e) if e.kind() == ErrorKind::InvalidInput => return Err("that is too much at once".into()),
            Ok(None) => *lane = None,
            Err(e) => {
                *lane = None;
                return Err(format!("the part of Chatty that started it does not answer: {e}"));
            }
        }
        Err(ENDED.into())
    }
}

/// The launcher, as the key holder asks it.
pub struct Launcher {
    quick: Lane,
    tor: Lane,
    keyring: Lane,
    clipboard: Lane,
    erase: Lane,
    looks: Mutex<Option<Channel>>,
    locks: Mutex<Option<Channel>>,
    /// (Without a lock: who has this process halted would have what is held in it, too.)
    last: Channel,
    starts: Lane,
    confirmed: Mutex<Option<Channel>>,
    has_window: bool,
}

const OTHER_ANSWER: &str = "the part of Chatty that started it gave another answer";

/// The launcher, once it does all that this process may do no more.
static DOES_THE_REST: OnceLock<Arc<Launcher>> = OnceLock::new();

/// Whom to ask for what takes more rights than this process has. None: it does that itself.
pub fn does_the_rest() -> Option<&'static Arc<Launcher>> {
    DOES_THE_REST.get()
}

impl Launcher {
    pub fn new(lanes: Lanes) -> io::Result<Launcher> {
        Launcher::beside(lanes, false)
    }

    /// `window`: Chatty has a window of its own.
    pub fn beside(lanes: Lanes, window: bool) -> io::Result<Launcher> {
        let Lanes { quick, tor, keyring, clipboard, erase, looks, locks, last, starts, confirmed } = lanes;
        quick.wait_at_most(channel::TRY)?;
        // (The others may wait for you, as the keyring does when it asks for its password.)
        tor.wait_at_most(channel::TRY)?;
        let [quick, tor, keyring, clipboard, erase, starts] = [quick, tor, keyring, clipboard, erase, starts].map(Lane::new);
        let [looks, locks, confirmed] = [Some(looks), Some(locks), window.then_some(confirmed)].map(Mutex::new);
        Ok(Launcher { quick, tor, keyring, clipboard, erase, looks, locks, last, starts, confirmed, has_window: window })
    }

    fn ask(&self, what: &ToLauncher) -> Result<FromLauncher, String> {
        match self.quick.ask(what, channel::TRIES)? {
            FromLauncher::Failed { why } => Err(why),
            answer => Ok(answer),
        }
    }

    /// Say what holds for the whole chat, and hear from now on what it sees of your other programs. From here on,
    /// this process leaves to it all that it won't be able to do. Gives the processes of the launcher, the network
    /// part, and the one that handles files.
    pub fn begin(self: &Arc<Self>, begin: Begin) -> Result<[u32; 3], String> {
        let FromLauncher::Begun { parts } = self.ask(&ToLauncher::Begin(begin))? else { return Err(OTHER_ANSWER.into()) };
        let looks = lock(&self.looks).take().ok_or("this chat has begun already")?;
        if cfg!(windows) {
            let _ = DOES_THE_REST.set(self.clone());
            return Ok(parts); // (there this process still looks itself: whom it finds is who has its own memory open)
        }
        integrity::others_are_looked_at();
        let hears = move || {
            // (when it ends, or says what no Chatty says, nothing more is seen: `integrity` stops Chatty for that)
            while let Ok(Some((Looked(findings), _))) = looks.receive() {
                integrity::seen_of_others(findings);
            }
        };
        std::thread::Builder::new().name("chatty-looks".into()).spawn(hears).map_err(|e| e.to_string())?;
        let _ = DOES_THE_REST.set(self.clone());
        Ok(parts)
    }

    /// Where it asks this process to lock. Once: whoever takes this answers.
    pub(super) fn take_locks(&self) -> Option<Channel> {
        lock(&self.locks).take()
    }

    /// Where it tells of the files that you said yes to in the window. Once, and None without a window.
    pub(super) fn take_confirmed(&self) -> Option<Channel> {
        lock(&self.confirmed).take()
    }

    /// Whether Chatty has a window of its own. (It reads the clipboard then, and copies to it.)
    pub fn has_window(&self) -> bool {
        self.has_window
    }

    /// Have it do what Chatty Guard needs an administrator for, or undo it. It waits for your answer to Windows.
    /// True: Chatty's program is somewhere else now, so the launcher ends all of this Chatty, and starts that one.
    pub fn guard(&self, on: bool) -> Result<bool, String> {
        match self.starts.ask(&StartAsks::Guard(on), 1)? {
            StartSays::Done { restarts } => Ok(restarts),
            StartSays::Not { why } => Err(why),
            StartSays::Address { .. } => Err(OTHER_ANSWER.into()),
        }
    }

    /// Open the profile `name` in a window of its own. `new`: make it first.
    pub fn open_profile(&self, name: &str, new: bool) -> Result<(), String> {
        if name != crate::profiles::DEFAULT {
            crate::profiles::check_name(name).map_err(|e| e.to_string())?;
        }
        match self.starts.ask(&StartAsks::Profile { name: name.to_owned(), new }, 1)? {
            StartSays::Done { .. } => Ok(()),
            StartSays::Not { why } => Err(why),
            StartSays::Address { .. } => Err(OTHER_ANSWER.into()),
        }
    }

    /// Have it install this Chatty: see [`crate::install::install`].
    pub fn install(&self) -> Result<(), String> {
        self.set_up(SetupAsks::Install)
    }

    /// Have it get Chatty's own Tor: see [`tor_bundle::get_asked`], and if you were not `asked`, [`tor_bundle::get`].
    pub fn get_tor(&self, asked: bool) -> Result<(), String> {
        self.set_up(SetupAsks::GetTor { asked })
    }

    fn set_up(&self, what: SetupAsks) -> Result<(), String> {
        match self.starts.ask(&StartAsks::Setup(what), 1)? {
            StartSays::Done { .. } => Ok(()),
            StartSays::Not { why } => Err(why),
            StartSays::Address { .. } => Err(OTHER_ANSWER.into()),
        }
    }

    /// Have it run Tor for a moment, before the chat has begun, to make the address of the inbox in `home`, or to find the one it has.
    pub fn make_address(&self, home: &Path, port: u16) -> Result<String, String> {
        match self.starts.ask(&StartAsks::Setup(SetupAsks::Address { home: home.to_owned(), port }), 1)? {
            StartSays::Address { address, tor } => {
                tor.remember();
                Ok(address)
            }
            StartSays::Not { why } => Err(why),
            StartSays::Done { .. } => Err(OTHER_ANSWER.into()),
        }
    }

    /// Open the place where your inbox takes connections from Tor, for the network part. Says where it is.
    pub fn listen(&self, place: Place) -> Result<Place, String> {
        match self.ask(&ToLauncher::Listen { place })? {
            FromLauncher::Listening { place } => Ok(place),
            _ => Err(OTHER_ANSWER.into()),
        }
    }

    /// Open the file at `path`, which you want to send, for the part that handles files. Its size.
    pub fn open_to_send(&self, id: Id, path: &Path) -> Result<u64, String> {
        match self.ask(&ToLauncher::ToSend { id, path: path.to_owned() })? {
            FromLauncher::Opened { size } => Ok(size),
            _ => Err(OTHER_ANSWER.into()),
        }
    }

    /// Whether it still does its work.
    pub fn is_alive(&self) -> bool {
        self.ask(&ToLauncher::Alive).is_ok()
    }

    /// Where Chatty's own Tor takes connections from now on.
    pub fn tor_is_at(&self, place: Option<Place>) -> Result<(), String> {
        self.ask(&ToLauncher::TorAt { place }).map(drop)
    }

    /// Whether a debugger is a reason to erase your keys from the disk too.
    pub fn erase_on_debugger(&self, yes: bool) {
        let _ = self.ask(&ToLauncher::EraseOnDebugger(yes)); // (if it has ended, so has the chat)
    }

    /// This process ends because of a debugger. (The launcher does not see its end before the debugger allows that.)
    pub fn debugged(&self) {
        let _ = self.last.send(&Debugged, None);
    }

    /// What it finds among your other programs now.
    pub(crate) fn look(&self) -> Result<Vec<Finding>, String> {
        match self.ask(&ToLauncher::Look)? {
            FromLauncher::Looked { findings } => Ok(findings),
            _ => Err(OTHER_ANSWER.into()),
        }
    }

    /// See [`crate::profiles::open_beside`].
    pub fn open_beside(&self) -> io::Result<Vec<String>> {
        match self.ask(&ToLauncher::Beside).map_err(io::Error::other)? {
            FromLauncher::Beside { names } => Ok(names),
            _ => Err(io::Error::other(OTHER_ANSWER)),
        }
    }

    /// Have it start Tor: see [`OnionService::start`], and without a port [`OnionService::unpublished`].
    pub fn start_tor(self: &Arc<Self>, port: Option<u16>, access: FindAccess, log: Log) -> Result<OnionService, String> {
        let mut told = access();
        let (address, place, is) = match self.tor.ask(&TorAsks::Start { port, access: told.clone() }, TRIES_FOR_TOR)? {
            TorSays::Started { address, place, tor } => (address, place, tor),
            TorSays::Failed { why } => return Err(why),
            _ => return Err(OTHER_ANSWER.into()),
        };
        is.remember();
        let (looks, ends) = (self.clone(), self.clone());
        let look = move || {
            let now = access();
            let changed = (now != told).then(|| now.clone());
            let Ok(TorSays::Runs { restarts, tor, log: said }) = looks.tor.ask(&TorAsks::Look { access: changed }, channel::TRIES) else {
                return None;
            };
            told = now;
            tor.remember();
            said.iter().for_each(|(level, text)| log(*level, text));
            Some(restarts)
        };
        let end = move || drop(ends.tor.ask::<_, TorSays>(&TorAsks::Stop, channel::TRIES));
        OnionService::kept_elsewhere(address, place, look, end)
    }

    /// See [`crate::clipboard::copy`].
    pub fn copy(&self, text: &str) -> bool {
        let text = Zeroizing::new(text.to_owned());
        matches!(self.clipboard.ask(&ClipboardAsks::Copy(text), 1), Ok(ClipboardSays::Copied(true)))
    }

    /// See [`crate::clipboard::paste`].
    pub fn paste(&self) -> Zeroizing<String> {
        match self.clipboard.ask(&ClipboardAsks::Paste, 1) {
            Ok(ClipboardSays::Pasted(text)) => text,
            _ => Zeroizing::default(),
        }
    }

    /// Ask the OS keyring. What `keystore::keyring_missing` looks for is in the error, if there is none.
    pub fn keyring(&self, what: &KeyringAsks) -> keyring::Result<Option<Zeroizing<Vec<u8>>>> {
        let failed = |why: String| keyring::Error::PlatformFailure(why.into());
        match self.keyring.ask(what, 1).map_err(failed)? {
            KeyringSays::Done => Ok(None),
            KeyringSays::Value(value) => Ok(Some(value)),
            KeyringSays::Nothing => Err(keyring::Error::NoEntry),
            KeyringSays::Missing => Err(failed(keystore::NO_KEYRING.into())),
            KeyringSays::Failed { why } => Err(failed(why)),
        }
    }

    /// Erase your keys now, as `chatty wipe` does. What to say about it.
    pub fn erase(&self) -> String {
        match self.erase.ask(&EraseNow, 1) {
            Ok(Erased(said)) => said,
            Err(why) => format!("It may be that not everything was erased: {why}. Run: chatty wipe"),
        }
    }
}

impl TorIs {
    fn now() -> TorIs {
        let used = tor_bundle::used();
        TorIs {
            own: used.as_ref().is_some_and(|tor| tor.own),
            path: used.map_or_else(|| "tor".into(), |tor| tor.path),
            memory: tor::memory().unwrap_or(tor::Memory::Open("it was not looked at".into())),
        }
    }

    /// For what this process says of the Tor it uses.
    fn remember(self) {
        tor_bundle::uses(tor_bundle::Used { path: self.path, own: self.own });
        tor::memory_is(self.memory);
    }
}

#[derive(Default)]
struct State {
    /// Chatty's own Tor.
    tor: Mutex<Option<Place>>,
    /// Where your inbox takes connections. A socket file there is to be removed at the end.
    inbox: Mutex<Option<Place>>,
    /// Your Chatty folder, once the chat has begun.
    home: OnceLock<PathBuf>,
    /// The processes of this chat, once it has begun.
    parts: OnceLock<Vec<u32>>,
    erase_on_debugger: AtomicBool,
    /// The key holder said that it ends because of a debugger.
    debugged: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the launcher has to do with Chatty's own window, where there is one.
pub struct OfWindow {
    /// To the window part, for [`WindowAsks`] and [`WindowGets`].
    pub window: Arc<Channel>,
    /// To the part that handles files, for [`Checks`].
    pub checks: Channel,
    pub dialogs: Dialogs,
    /// Starts what a button is for. It is asked only after a click or key of the person's in the window, once for each.
    pub start: Box<dyn Fn(StartAsks) -> StartSays + Send>,
}

/// What the launcher does, for as long as the others ask.
pub struct Serving(Arc<State>, SystemTime);

/// The processes of a chat, apart from the launcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct Pids {
    pub key_holder: u32,
    pub network: u32,
    pub files: u32,
}

/// Answer each question until the other end is gone, or says what no Chatty says: then it is not Chatty's any more.
fn answer<Q: Wire, A: Wire>(lane: &Channel, mut answer: impl FnMut(Q) -> A) {
    while let Ok(Some((asked, _))) = lane.receive::<Q>() {
        if lane.send(&answer(asked), None).is_err() {
            return;
        }
    }
}

impl Serving {
    /// Answer the key holder and the network part, each link in a thread of its own. Only the part that handles
    /// files asks for nothing.
    pub fn start(lanes: Lanes, network: Channel, files: Option<Channel>, pids: Pids) -> io::Result<Serving> {
        Serving::beside(lanes, network, files, pids, None)
    }

    /// The same, with Chatty's own window, if there is one. That is settled here, for as long as the chat goes on.
    pub fn beside(lanes: Lanes, network: Channel, files: Option<Channel>, pids: Pids, window: Option<OfWindow>) -> io::Result<Serving> {
        // (what the window is for is refused to the key holder on the links that it has for a terminal)
        let (has_window, files) = (window.is_some(), files.filter(|_| window.is_none()));
        let (state, begun) = (Arc::new(State::default()), SystemTime::now());
        let network = Arc::new(network);
        let thread = |name: &str| std::thread::Builder::new().name(name.into());
        let Lanes { quick, tor, keyring, clipboard, erase, looks, locks, last, starts, confirmed } = lanes;
        let mut looks = Some(looks);

        let (quick_state, to_network) = (state.clone(), network.clone());
        thread("for-key-holder").spawn(move || {
            answer(&quick, |asked| match asked {
                ToLauncher::Begin(begin) => {
                    let begun = looks.take().ok_or_else(|| "this chat has begun already".to_owned());
                    begun.and_then(|looks| quick_state.begin(begin, looks, pids)).unwrap_or_else(|why| FromLauncher::Failed { why })
                }
                asked => {
                    quick_state.answer(asked, &to_network, files.as_ref()).unwrap_or_else(|e| FromLauncher::Failed { why: e.to_string() })
                }
            });
        })?;
        let for_network = state.clone();
        thread("for-network").spawn(move || {
            while let Ok(Some((NetworkAsks::Tor { id }, _))) = network.receive::<NetworkAsks>() {
                let sent = match for_network.connect() {
                    Ok(stream) => network.send(&NetworkGets::Tor { id }, Some(stream)),
                    Err(why) => network.send(&NetworkGets::NoTor { id, why }, None),
                };
                if sent.is_err() {
                    return;
                }
            }
        })?;
        let for_tor = state.clone();
        thread("for-tor").spawn(move || {
            let mut runs = None;
            answer(&tor, |asked| for_tor.keep_tor(asked, &mut runs).unwrap_or_else(|why| TorSays::Failed { why }));
        })?;
        thread("for-keyring").spawn(move || answer(&keyring, ask_keyring))?;
        thread("for-clipboard").spawn(move || {
            answer(&clipboard, |asked| match asked {
                ClipboardAsks::Copy(_) if has_window => ClipboardSays::Copied(false),
                ClipboardAsks::Paste if has_window => ClipboardSays::Pasted(Zeroizing::default()),
                ClipboardAsks::Copy(text) => ClipboardSays::Copied(crate::clipboard::copy(&text)),
                ClipboardAsks::Paste => {
                    let text = crate::clipboard::paste();
                    let end = (0..=text.len().min(MAX_CLIPBOARD)).rev().find(|&end| text.is_char_boundary(end)).unwrap_or(0);
                    ClipboardSays::Pasted(Zeroizing::new(text[..end].to_owned()))
                }
            });
        })?;
        match window {
            Some(OfWindow { window, checks, dialogs, start }) => {
                let used = Arc::new(picks::Used::default());
                let hears = used.clone();
                thread("for-window").spawn(move || picks::serve(&window, &checks, &confirmed, &hears, &dialogs))?;
                let for_starts = state.clone();
                thread("for-starts").spawn(move || {
                    answer(&starts, |asked| match asked {
                        StartAsks::Setup(what) => for_starts.set_up(what).unwrap_or_else(|why| StartSays::Not { why }),
                        asked if used.take() => start(asked),
                        _ => StartSays::Not { why: "Chatty got no click or key from you for that. Press the button again".into() },
                    });
                })?;
            }
            None => {
                let not = || StartSays::Not { why: "only Chatty with a window of its own does that".into() };
                thread("for-starts").spawn(move || answer(&starts, |_: StartAsks| not()))?;
            }
        }
        thread("for-locks").spawn(move || {
            if let Some(asker) = triggers::Asker::once_it_can_lock(locks) {
                triggers::system::watch(asker);
            }
        })?;
        let at_the_end = state.clone();
        thread("for-last-word").spawn(move || {
            let said = last.receive::<Debugged>();
            // Your address goes with the key holder, also if something keeps this process from hearing that it ended.
            tor::stop_all();
            if matches!(said, Ok(Some(_))) {
                at_the_end.debugged.store(true, Ordering::SeqCst);
                crate::starter::look_now();
            }
        })?;
        let for_erase = state.clone();
        thread("for-erase").spawn(move || {
            answer(&erase, |EraseNow| {
                let Some(home) = for_erase.home.get() else { return Erased("Nothing was erased: the chat has not begun.".into()) };
                Erased(crate::cli::panic_erase(home.clone())())
            });
        })?;
        Ok(Serving(state, begun))
    }

    /// Windows keeps the part that handles files from every folder. So this process makes the received ones, as the key
    /// holder asks on the link `asked`, gives them to that part by the link `gives`, and names them once they are whole.
    #[cfg(windows)]
    pub fn save(&self, asked: Channel, gives: Channel) -> io::Result<()> {
        let saves = move || super::files::keep(&asked, &gives);
        // (an error: the key holder said what no Chatty says, and gets no answer any more)
        std::thread::Builder::new().name("for-saving".into()).spawn(saves).map(drop)
    }

    /// Clean up, once the others have ended.
    pub fn end(&self) {
        tor::stop_all();
        #[cfg(unix)]
        if let Some(Place::Socket(file)) = lock(&self.0.inbox).take() {
            let _ = std::fs::remove_file(file);
        }
    }

    pub fn is_debugged(&self) -> bool {
        self.0.debugged.load(Ordering::SeqCst)
    }

    /// Tell the next start of what ended this chat, if nobody else could: a part has no way to your Chatty folder, and one
    /// that a debugger holds may not have come to it.
    pub fn leave_note(&self, finding: Finding) {
        if let Some(home) = self.0.home.get().filter(|home| !integrity::noted_since(home, self.1)) {
            integrity::leave_note(home, &finding.into());
        }
    }

    /// Your Chatty folder, if you chose that a debugger is a reason to erase your keys from the disk too.
    pub fn to_erase(&self) -> Option<PathBuf> {
        self.0.home.get().filter(|_| self.0.erase_on_debugger.load(Ordering::SeqCst)).cloned()
    }
}

/// Open a file, which a sleeping disk, or one far away, can hold up for as long as it likes: what else is asked here
/// can't wait for that. One that is open too late closes again.
fn in_time<T: Send + 'static>(open: impl FnOnce() -> Result<T, FileError> + Send + 'static) -> Result<T, FileError> {
    static OPENING: AtomicUsize = AtomicUsize::new(0);
    let too_slow = || FileError(TOO_SLOW.into());
    if OPENING.fetch_add(1, Ordering::SeqCst) >= MOST_OPENING {
        OPENING.fetch_sub(1, Ordering::SeqCst);
        return Err(too_slow());
    }
    let (tell, told) = std::sync::mpsc::sync_channel(0);
    let opening = move || {
        let opened = open();
        OPENING.fetch_sub(1, Ordering::SeqCst);
        let _ = tell.send(opened);
    };
    if let Err(e) = std::thread::Builder::new().name("opens-a-file".into()).spawn(opening) {
        OPENING.fetch_sub(1, Ordering::SeqCst);
        return Err(FileError(e.to_string()));
    }
    told.recv_timeout(OPEN_WITHIN).unwrap_or_else(|_| Err(too_slow()))
}

fn ask_keyring(asked: KeyringAsks) -> KeyringSays {
    let entry = |of, name: &str| keystore::keyring_entry(keyring_service(of), name);
    let done = match &asked {
        KeyringAsks::Get { of, name } => match entry(*of, name).and_then(|entry| entry.get_secret()) {
            Ok(value) => return KeyringSays::Value(Zeroizing::new(value)),
            Err(e) => Err(e),
        },
        KeyringAsks::Set { of, name, value } => entry(*of, name).and_then(|entry| entry.set_secret(value)),
        KeyringAsks::Remove { of, name } => entry(*of, name).and_then(|entry| entry.delete_credential()),
    };
    match done {
        Ok(()) => KeyringSays::Done,
        Err(keyring::Error::NoEntry) => KeyringSays::Nothing,
        Err(e) if keystore::keyring_missing(&e) => KeyringSays::Missing,
        Err(e) => KeyringSays::Failed { why: e.to_string() },
    }
}

const fn keyring_service(of: Kept) -> &'static str {
    match of {
        Kept::Anchor => keystore::KEYRING_SERVICE,
        Kept::Secret => vault::KEYRING_SERVICE,
    }
}

/// An entry of the OS keyring, for a process that may not ask it.
#[derive(Debug)]
pub struct KeyringEntry {
    of: Kept,
    name: String,
}

impl KeyringEntry {
    /// None: it is not one of Chatty's.
    pub fn new(service: &str, name: &str) -> Option<KeyringEntry> {
        let of = [Kept::Anchor, Kept::Secret].into_iter().find(|&of| keyring_service(of) == service)?;
        Some(KeyringEntry { of, name: name.to_owned() })
    }

    fn ask(&self, asked: KeyringAsks) -> keyring::Result<Option<Zeroizing<Vec<u8>>>> {
        let launcher = does_the_rest().ok_or_else(|| keyring::Error::PlatformFailure(OTHER_ANSWER.into()))?;
        launcher.keyring(&asked)
    }
}

impl keyring::credential::CredentialApi for KeyringEntry {
    fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
        self.ask(KeyringAsks::Set { of: self.of, name: self.name.clone(), value: Zeroizing::new(secret.to_vec()) }).map(drop)
    }

    fn get_secret(&self) -> keyring::Result<Vec<u8>> {
        let value = self.ask(KeyringAsks::Get { of: self.of, name: self.name.clone() })?;
        value.map(|value| value.to_vec()).ok_or_else(|| keyring::Error::PlatformFailure(OTHER_ANSWER.into()))
    }

    fn get_password(&self) -> keyring::Result<String> {
        String::from_utf8(self.get_secret()?).map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            keyring::Error::BadEncoding(Vec::new())
        })
    }

    fn delete_credential(&self) -> keyring::Result<()> {
        self.ask(KeyringAsks::Remove { of: self.of, name: self.name.clone() }).map(drop)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The Tor that runs for the key holder.
struct Runs {
    service: OnionService,
    access: Arc<Mutex<Access>>,
    log: Arc<Mutex<Vec<(Level, String)>>>,
}

impl State {
    fn begin(&self, begin: Begin, looks: Channel, pids: Pids) -> Result<FromLauncher, String> {
        let Begin { home, bridges, own_tor, looks: allowed } = begin;
        if !home.is_absolute() || !home.is_dir() {
            return Err(format!("{} is no folder for Chatty", home.display()));
        }
        let bridges = bridges.and_then(|lines| if lines.is_empty() { Ok(None) } else { Bridges::parse(&lines).map(Some) });
        crate::bridges::use_only(bridges);
        tor_bundle::expect_own(own_tor);
        let Pids { key_holder, network, files } = pids;
        let own = std::process::id();
        let mut all = vec![own, key_holder, network, files];
        all.dedup();
        let _ = self.parts.set(all.clone());
        let look = move || loop {
            let found = if allowed { integrity::look_at_others(&all) } else { Vec::new() };
            if looks.send(&Looked(found), None).is_err() {
                return;
            }
            std::thread::sleep(integrity::INTERVAL);
        };
        if !cfg!(windows) {
            std::thread::Builder::new().name("chatty-looks".into()).spawn(look).map_err(|e| e.to_string())?;
        }
        integrity::leave_note_in(&home); // (one on this process)
        let _ = self.home.set(home);
        Ok(FromLauncher::Begun { parts: [own, network, files] })
    }

    /// What the first run needs. One click of yours there leads to all of it, so none is asked for here. Once the chat has begun, all
    /// that is left is a newer Tor, through the one that is there.
    fn set_up(&self, asked: SetupAsks) -> Result<StartSays, String> {
        if self.home.get().is_some() && asked != (SetupAsks::GetTor { asked: false }) {
            return Err("the chat has begun already".into());
        }
        match asked {
            SetupAsks::Install => crate::install::install()?,
            SetupAsks::GetTor { asked: true } => tor_bundle::get_asked(&|_| {})?,
            SetupAsks::GetTor { asked: false } => tor_bundle::get(&|_| {})?,
            SetupAsks::Address { home, port } => {
                if !home.is_absolute() || !home.is_dir() {
                    return Err(format!("{} is no folder for Chatty", home.display()));
                }
                let folder = home.join(crate::cli::INBOX_DIR);
                let service =
                    OnionService::start(&folder, port, Place::here(port), false, crate::tor_auth::nobody(), crate::logging::silent())?;
                return Ok(StartSays::Address { address: service.address.clone(), tor: TorIs::now() });
            }
        }
        Ok(StartSays::Done { restarts: false })
    }

    fn keep_tor(&self, asked: TorAsks, runs: &mut Option<Runs>) -> Result<TorSays, String> {
        match asked {
            TorAsks::Start { port, access } => {
                let folder = self.home.get().ok_or("the chat has not begun")?.join(crate::cli::INBOX_DIR);
                *lock(&self.tor) = None;
                *runs = None; // (which waits for its end)
                let access = Arc::new(Mutex::new(access));
                let said = Arc::new(Mutex::new(Vec::new()));
                let (kept, has) = (said.clone(), access.clone());
                let log: Log = Arc::new(move |level, text: &str| {
                    let mut said = lock(&kept);
                    if said.len() < MOST_SAID {
                        said.push((level, text.to_owned()));
                    }
                });
                let find: FindAccess = Arc::new(move || lock(&has).clone());
                let service = match port {
                    Some(port) => {
                        let inbox = lock(&self.inbox).clone().ok_or("your inbox does not run")?;
                        OnionService::start(&folder, port, inbox, true, find, log)?
                    }
                    None => OnionService::unpublished(&folder, find, log)?,
                };
                let place = service.socks.clone().ok_or("Tor takes no connections")?;
                *lock(&self.tor) = Some(place.clone());
                let address = service.address.clone();
                *runs = Some(Runs { service, access, log: said });
                Ok(TorSays::Started { address, place, tor: TorIs::now() })
            }
            TorAsks::Look { access } => {
                let runs = runs.as_ref().ok_or("Tor does not run")?;
                if let Some(access) = access {
                    *lock(&runs.access) = access;
                }
                let log = std::mem::take(&mut *lock(&runs.log));
                Ok(TorSays::Runs { restarts: *runs.service.restarts.borrow(), tor: TorIs::now(), log })
            }
            TorAsks::Stop => {
                *lock(&self.tor) = None;
                *runs = None;
                Ok(TorSays::Stopped)
            }
        }
    }

    fn answer(&self, asked: ToLauncher, network: &Channel, files: Option<&Channel>) -> io::Result<FromLauncher> {
        match asked {
            ToLauncher::Listen { place } => {
                let (listener, place) = self.listen(place, network)?;
                network.send(&NetworkGets::Listener, Some(listener))?;
                Ok(FromLauncher::Listening { place })
            }
            ToLauncher::Alive => Ok(FromLauncher::Done),
            ToLauncher::ToSend { id, path } => {
                let files = files.ok_or(ErrorKind::Unsupported)?;
                let (file, size) = in_time(move || crate::files::open_to_send(&path)).map_err(io::Error::other)?;
                files.send(&FileToSend { id }, Some(file.into()))?;
                Ok(FromLauncher::Opened { size })
            }
            // Once it starts Tor itself, it knows better.
            ToLauncher::TorAt { place } if self.home.get().is_some() => {
                if place.is_none() || place == *lock(&self.tor) {
                    Ok(FromLauncher::Done)
                } else {
                    Err(io::Error::other("Tor is somewhere else"))
                }
            }
            ToLauncher::TorAt { place } => {
                *lock(&self.tor) = place;
                Ok(FromLauncher::Done)
            }
            ToLauncher::Begin(_) => Err(ErrorKind::Unsupported.into()), // (see `Serving::start`)
            ToLauncher::EraseOnDebugger(yes) => {
                self.erase_on_debugger.store(yes, Ordering::SeqCst);
                integrity::erase_on_debugger(self.home.get().filter(|_| yes).cloned()); // (one on this process, too)
                Ok(FromLauncher::Done)
            }
            ToLauncher::Look => {
                let parts = self.parts.get().ok_or(ErrorKind::NotFound)?;
                Ok(FromLauncher::Looked { findings: integrity::look_at_others(parts) })
            }
            ToLauncher::Beside => {
                let home = self.home.get().ok_or(ErrorKind::NotFound)?;
                Ok(FromLauncher::Beside { names: crate::profiles::open_beside(home)? })
            }
        }
    }

    fn listen(&self, place: Place, network: &Channel) -> io::Result<(Handed, Place)> {
        if let Some(home) = self.home.get() {
            let known = Place::inbox_in(&home.join(crate::cli::INBOX_DIR)).map_err(io::Error::other)?;
            if known.is_some_and(|known| known != place) {
                return Err(ErrorKind::PermissionDenied.into());
            }
        }
        let (listener, place) = self.open(place, network)?;
        *lock(&self.inbox) = Some(place.clone());
        Ok((listener, place))
    }

    fn open(&self, place: Place, network: &Channel) -> io::Result<(Handed, Place)> {
        match place {
            Place::Port(address) => {
                let listener = std::net::TcpListener::bind(address)?;
                let place = listener.local_addr()?.into();
                Ok((channel::listener(listener, network)?, place))
            }
            #[cfg(unix)]
            Place::Socket(path) => {
                // One that was killed leaves its file, and nobody answers there any more.
                match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let listener = UnixListener::bind(&path)?;
                Ok((listener.into(), Place::Socket(path)))
            }
        }
    }

    /// A new connection to Chatty's own Tor.
    fn connect(&self) -> Result<Handed, String> {
        let place = lock(&self.tor).clone().ok_or("Tor does not run")?;
        let connected = match &place {
            Place::Port(address) if address.ip().is_loopback() => TcpStream::connect_timeout(address, CONNECT_WITHIN).and_then(|stream| {
                let _ = stream.set_nodelay(true);
                channel::connection(stream)
            }),
            Place::Port(_) => Err(ErrorKind::PermissionDenied.into()),
            #[cfg(unix)]
            Place::Socket(path) => crate::tor::connect_to_own(path).map(Handed::from),
        };
        connected.map_err(|e| format!("nothing answers at {place} ({e})"))
    }
}

#[cfg(windows)]
#[cfg(test)]
mod tests {
    use super::*;

    const INSIDE: &str = "CHATTY_TEST_LAUNCHER";

    /// What tests/launcher.rs shows on Linux, as far as both ends can be in one process. What a chat begins with is said
    /// once in a process, so this is one of its own.
    #[test]
    fn the_launcher_does_only_what_belongs_to_the_chat() {
        if let Some(folder) = std::env::var_os(INSIDE) {
            return inside(Path::new(&folder));
        }
        let dir = tempfile::tempdir().unwrap();
        let mut again = std::process::Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", "parts::launcher::tests::the_launcher_does_only_what_belongs_to_the_chat", "--nocapture"]);
        let out = again.env(INSIDE, dir.path()).env("CHATTY_NO_KEYRING", "1").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    fn inside(folder: &Path) {
        let home = folder.join("home");
        std::fs::create_dir_all(home.join("inbox")).unwrap();
        let (serves, asks) = lanes().unwrap();
        let (network, gets) = channel::pair().unwrap();
        let serving = Serving::start(serves, network, None, Pids::default()).unwrap();
        let launcher = Arc::new(Launcher::new(asks).unwrap());
        let start = || launcher.tor.ask::<_, TorSays>(&TorAsks::Start { port: None, access: Access::default() }, 1);

        // Before the chat has begun, it knows of no folder to run a Tor in, nor one to erase.
        assert!(matches!(start(), Ok(TorSays::Failed { why }) if why.contains("not begun")));
        assert!(launcher.erase().contains("Nothing was erased"));
        // (asked as `begin` does, but this process goes on doing all of it itself: it is the launcher, too)
        let begin = |home: &Path| {
            launcher.ask(&ToLauncher::Begin(Begin { home: home.to_owned(), bridges: Ok(String::new()), own_tor: true, looks: false }))
        };
        assert!(matches!(begin(&home), Ok(FromLauncher::Begun { .. })));
        assert!(begin(folder).unwrap_err().contains("begun already"));
        // The first run is over then. All that it still gets is a newer Tor, through the one that is there.
        let steps = [SetupAsks::Install, SetupAsks::GetTor { asked: true }, SetupAsks::Address { home: home.clone(), port: 7878 }];
        assert!(steps.into_iter().all(|step| serving.0.set_up(step).unwrap_err().contains("begun already")));
        assert!(launcher.install().unwrap_err().contains("only Chatty with a window"));

        // Nobody can have it connect to anything that isn't Chatty's own Tor.
        assert!(launcher.tor_is_at(Some(Place::here(22))).is_err());
        gets.send(&NetworkAsks::Tor { id: 1 }, None).unwrap();
        assert!(matches!(gets.receive::<NetworkGets>().unwrap(), Some((NetworkGets::NoTor { id: 1, .. }, None))));

        // It erases, though the part with the keys still runs.
        std::fs::write(home.join("identity.key"), "keys").unwrap();
        let _in_use = crate::wipe::InUse::share(&home).unwrap();
        let said = launcher.erase();
        assert!(!home.join("identity.key").exists(), "{said}");

        // The last word of the part with the keys is heard, though that has not ended.
        assert!(!serving.is_debugged());
        launcher.debugged();
        let asked = std::time::Instant::now();
        while !serving.is_debugged() {
            assert!(asked.elapsed().as_secs() < 10, "nobody heard it");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(serving.to_erase().is_none(), "you did not choose that");
    }
}

#[cfg(test)]
mod tests_of_opening {
    use super::*;

    #[test]
    fn a_file_that_takes_too_long_to_open_is_given_up() {
        assert_eq!(in_time(|| Ok(1)), Ok(1));
        assert_eq!(in_time(|| Err::<(), _>(FileError("no".into()))), Err(FileError("no".into())));
        let asked = std::time::Instant::now();
        let (go_on, stuck) = std::sync::mpsc::channel::<()>();
        let stuck = move || {
            let _ = stuck.recv();
            Ok(())
        };
        assert_eq!(in_time(stuck), Err(FileError(TOO_SLOW.into())));
        assert!(asked.elapsed() < Duration::from_secs(5));
        drop(go_on);
        assert_eq!(in_time(|| Ok(2)), Ok(2), "the next one");
    }
}
