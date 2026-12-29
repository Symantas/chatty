// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How the launcher starts the network part, the one that handles files and the window on Windows, and hands the key holder its ends.
//!
//! These come first, each in its container (see [`crate::sandbox::windows`]), and say whether all their limits
//! hold. Only then is there a key holder, and a passphrase to type.
#![allow(unsafe_code)]

use std::io;
use std::ptr::null_mut;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::System::Threading::TerminateProcess;

use super::channel::Channel;
use super::files::LINKS;
use super::launcher::{Lanes, Launcher, LANES};
use super::window::{Ends as EndsWindow, Pane, HUNG};
use super::Others;
use crate::integrity::{say_before_stop, threads_of_part, INTERVAL, TAMPER_EXIT};
use crate::sandbox::windows::{given, made_by, pipe, start, Worker};
use crate::sandbox::{Allowed, Part};
use crate::winapi::{Owned, HANDLE};

/// How long a part has to start: on a slow computer Windows looks at the program first.
const READY_WITHIN: Duration = Duration::from_secs(60);

/// The network part, the one that handles files, the window if there is one, and all links of a chat.
pub struct Made {
    /// In the order of [`Part`].
    pub workers: Vec<Working>,
    /// The launcher's own ends.
    pub to_key_holder: Lanes,
    pub to_network: Channel,
    pub to_files: Channel,
    /// For [`Serving::save`](super::launcher::Serving::save).
    pub saves: (Channel, Channel),
    /// With a window: the launcher's ends to that, and for its files to the part that handles them.
    pub window: Option<(Channel, Channel)>,
    /// What the key holder is to get.
    pub key_holder: Ends,
}

pub struct Working {
    pub part: Part,
    pub worker: Worker,
    /// What the launcher found in it, and so ended it.
    pub found: Found,
}

pub type Found = Arc<OnceLock<String>>;

/// The key holder's ends of its links: those to the launcher, in the order of [`Lanes`], those for files, in the order
/// that [`Files::start`](super::files::Files::start) takes, the one to the network part, and what it hands streams to that part with.
/// The last two are none without a window: the one to that, and what it ends that part with.
pub struct Ends([Owned; Ends::COUNT]);

/// Start them. `arguments` are what a list of programs shows of each. `window`: Chatty has one of its own.
pub fn make(arguments: impl Fn(Part) -> Vec<&'static str>, window: bool) -> Result<Made, String> {
    let cannot = |e: io::Error| format!("a link between its parts: {e}");
    let link = || pipe().map_err(cannot);
    let begin = |part, links| start(part, &arguments(part), links).map_err(|why| format!("{part}: {why}"));
    let gives = |ours, worker: &Worker| Channel::new(ours, Some(worker.may_be_given()?), false);
    let (to_network, network_to_launcher) = link()?;
    let (network, network_to_key_holder) = link()?;
    let speaks = begin(Part::Network, vec![network_to_key_holder, network_to_launcher])?;
    let [(receiving, a), (sending, b), (alive, c)] = [link()?, link()?, link()?];
    let [(to_files, d), (begun, e)] = [link()?, link()?];
    let mut for_files = vec![a, b, c, d, e];
    let checks = if window { Some(link()?) } else { None };
    let checks = checks.map(|(ours, theirs)| {
        for_files.push(theirs);
        ours
    });
    let handles = begin(Part::Files, for_files)?;
    let checks = checks.map(|checks| gives(checks, &handles)).transpose().map_err(cannot)?;
    let draws = match window {
        false => None,
        true => {
            let [(to_window, f), (pane, g)] = [link()?, link()?];
            let draws = begin(Part::Window, vec![g, f])?;
            super::launcher::dialog::may_come_to_front(draws.id());
            Some((Channel::new(to_window, None, false).map_err(cannot)?, pane, draws))
        }
    };
    let (to_network, to_files) = (gives(to_network, &speaks).map_err(cannot)?, gives(to_files, &handles).map_err(cannot)?);
    let begun = gives(begun, &handles).map_err(cannot)?;
    let process = speaks.may_be_given().map_err(cannot)?;
    let mut workers = vec![ready(Part::Network, speaks, &to_network)?, ready(Part::Files, handles, &to_files)?];
    let (mut window, mut last_two) = (None, [Owned(null_mut()), Owned(null_mut())]);
    if let (Some((to_window, pane, draws)), Some(checks)) = (draws, checks) {
        last_two = [pane, draws.may_be_ended().map_err(cannot)?];
        workers.push(ready(Part::Window, draws, &to_window)?);
        window = Some((to_window, checks));
    }
    let (mut lanes, mut ends) = (Vec::new(), Vec::new());
    for _ in 0..LANES {
        let (ours, theirs) = link()?;
        lanes.push(Channel::new(ours, None, false).map_err(cannot)?);
        ends.push(theirs);
    }
    let (keeps, theirs) = link()?;
    let keeps = Channel::new(keeps, None, false).map_err(cannot)?;
    ends.extend([receiving, sending, alive, theirs, network, process]);
    ends.extend(last_two);
    let (Ok(lanes), Ok(ends)) = (<[Channel; LANES]>::try_from(lanes), ends.try_into()) else { return Err("a link is missing".into()) };
    Ok(Made { workers, to_key_holder: lanes.into(), to_network, to_files, saves: (keeps, begun), window, key_holder: Ends(ends) })
}

/// Wait until `worker` says over its link to the launcher that all its limits hold.
fn ready(part: Part, worker: Worker, link: &Channel) -> Result<Working, String> {
    link.hear_ready(READY_WITHIN).map_err(|why| match worker.ended() {
        Some(code) => format!("{part}: {why} ({code:#x})"),
        None => format!("{part}: {why}"),
    })?;
    let found = watch(&worker).map_err(|why| format!("{part}: {why}"))?;
    Ok(Working { part, worker, found })
}

/// Look for threads that another program put into `worker`, now and as often as a watchdog does. Windows shows a
/// container none of its threads, so it can't look itself. If there is one, or it can't be told, the worker ends.
pub(crate) fn watch(worker: &Worker) -> Result<Found, String> {
    threads_of_part(worker.handle())?;
    let (found, theirs) = (Found::default(), worker.copy().map_err(|e| format!("a handle to watch it with: {e}"))?);
    let tell = found.clone();
    let looking = move || loop {
        std::thread::sleep(INTERVAL);
        let seen = threads_of_part(theirs.handle());
        if theirs.ended().is_some() {
            return;
        }
        if let Err(why) = seen {
            let _ = tell.set(why);
            theirs.end(TAMPER_EXIT as u32);
            return;
        }
    };
    let thread = std::thread::Builder::new().name("chatty-watchdog".into()).spawn(looking);
    thread.map(|_| found).map_err(|e| format!("the system refuses its watchdog a thread: {e}"))
}

/// Do what `part` is there for, within its limits, until the key holder has ended.
pub(crate) fn work(part: Part, links: Vec<Owned>) -> Result<(), String> {
    let cannot = |e: io::Error| format!("its links: {e}");
    let launchers_id = links.last().map_or(0, made_by); // (for the window part: its last link is the one to the launcher)
    let links = links.into_iter().map(|link| Channel::new(link, None, true)).collect::<io::Result<Vec<_>>>().map_err(cannot)?;
    let nothing = "it has nothing to do";
    match part {
        Part::Network => {
            let [key_holder, launcher] = links.try_into().map_err(|_| nothing)?;
            super::network::run(key_holder, limited(part, launcher)?).map_err(|e| e.to_string())
        }
        Part::Files => {
            let mut links = links;
            let checks = if links.len() > 5 { links.pop() } else { None }; // (only with a window)
            let [receiving, sending, alive, launcher, begun] = links.try_into().map_err(|_| nothing)?;
            super::files::run([receiving, sending, alive], limited(part, launcher)?, begun, checks).map_err(|e| e.to_string())
        }
        Part::Window => {
            let [key_holder, launcher] = links.try_into().map_err(|_| nothing)?;
            super::window::run(key_holder, limited(part, launcher)?, launchers_id).map_err(|e| e.to_string())
        }
        Part::Launcher | Part::KeyHolder => Err(nothing.into()),
    }
}

/// Limit this process to what `part` needs, and tell the launcher whether that worked, over its link, which this gives back.
fn limited(part: Part, launcher: Channel) -> Result<Channel, String> {
    let launcher = Arc::new(launcher);
    let hears = launcher.clone();
    crate::integrity::launcher_erases();
    say_before_stop(Some(Box::new(move |why| drop(hears.say_ready(&Err(why))))));
    let ready = crate::hardening::harden_part(|| crate::sandbox::enter(part, &Allowed::default()));
    launcher.say_ready(&ready).map_err(|e| format!("its links: {e}"))?;
    ready?;
    say_before_stop(None); // from here on, others speak over that link
    Arc::into_inner(launcher).ok_or_else(|| "it is stopping".into())
}

/// Ends the window part, for whoever finds that it answers no more.
fn ends_a_window(process: Owned) -> EndsWindow {
    let process = std::sync::Mutex::new(Some(process.into_raw() as usize));
    Box::new(move || {
        if let Some(process) = process.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let process = Owned(process as HANDLE);
            // SAFETY: a handle of our own to a process that the launcher made, which may do that.
            unsafe { TerminateProcess(process.0, HUNG) };
        }
    })
}

/// Let no program that this process starts have it: what a starter gives, it gives so that it can be passed on.
pub(crate) fn only_ours(handle: HANDLE) -> bool {
    // SAFETY: only changes a flag of a handle, if there is one with this number.
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0 }
}

impl Ends {
    pub(crate) const COUNT: usize = LANES + LINKS + 2 + Ends::OF_WINDOW;
    /// So many of them are only there with a window.
    const OF_WINDOW: usize = 2;

    /// Those that there are without a window, and the others.
    pub(crate) fn both<T>(all: &[T; Ends::COUNT]) -> (&[T], &[T]) {
        all.split_at(Ends::COUNT - Ends::OF_WINDOW)
    }

    pub(crate) fn handles(&self) -> [HANDLE; Ends::COUNT] {
        self.0.each_ref().map(|end| end.0)
    }

    /// From the numbers that the starter told, in the process that it gave them to. None: there are none.
    pub(crate) fn told(numbers: [u64; Ends::COUNT]) -> Option<Ends> {
        (!Ends::both(&numbers).0.contains(&0)).then(|| Ends(numbers.map(given)))
    }

    /// The other parts, as the key holder reaches them, and the window, if there is one.
    pub fn others(self) -> io::Result<(Others, Option<Pane>)> {
        if !self.0.iter().all(|end| !end.is_open() || only_ours(end.0)) {
            return Err(io::Error::last_os_error());
        }
        let mut ends = self.0.into_iter();
        let mut links = ends.by_ref().take(LANES + LINKS).map(|end| Channel::new(end, None, false)).collect::<io::Result<Vec<_>>>()?;
        let missing = || io::Error::from(io::ErrorKind::NotFound);
        let files: [Channel; LINKS] = links.split_off(LANES).try_into().map_err(|_| missing())?;
        let lanes: [Channel; LANES] = links.try_into().map_err(|_| missing())?;
        let (network, process) = (ends.next().ok_or_else(missing)?, ends.next().ok_or_else(missing)?);
        let window = match (ends.next().filter(Owned::is_open), ends.next().filter(Owned::is_open)) {
            (Some(link), Some(process)) => Some(super::window::pane(Channel::new(link, None, false)?, ends_a_window(process))?),
            _ => None,
        };
        let launcher = Arc::new(Launcher::beside(lanes.into(), window.is_some())?);
        Ok((Others { launcher, network: Channel::new(network, Some(process), false)?, files }, window))
    }
}
