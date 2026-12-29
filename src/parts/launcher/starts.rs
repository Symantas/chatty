// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What a button of Chatty's own window starts: a Chatty of its own, with a command that only the launcher knows.
//!
//! Who asks says no more than which button it was, and the name of a profile. What came of `chatty guard lock` is told by its
//! exit code and by the error that it writes, as in a terminal. Each needs a click or key of yours in the window ([`super::picks::Used`]).
#![cfg_attr(not(windows), allow(dead_code))] // (only Windows has that window so far)

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use super::super::wire::{StartAsks, StartSays};
use crate::cli::AGREED;
use crate::install::{self, Place};
use crate::{lockdown, profiles, protocol};

/// So much is kept of what a command writes, in bytes.
const MOST_WRITTEN: u64 = 16 << 10;
/// So many characters of it are shown.
const MOST_SHOWN: usize = 400;

/// The Chatty to go on as, once this one has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Next {
    program: PathBuf,
    /// You just turned protection on: it is told so.
    agreed: bool,
}

/// So many new profiles are made from one window. (Opening one again has no such end.)
const MOST_NEW: u32 = 5;
/// After Chatty Guard was not turned on or off, as you said no to Windows, it waits so long before it asks again: twice as long each
/// time, up to the second one.
const PAUSES: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(60)];

/// Starts what the buttons are for, one at a time.
pub struct Starts {
    /// The Chatty folder that this Chatty was started with, if you gave it one: another profile is in the same.
    home: Option<OsString>,
    next: Mutex<Option<Next>>,
    limits: Mutex<Limits>,
}

/// What was started so far, as far as it counts for what comes next.
#[derive(Debug, Default)]
struct Limits {
    new: u32,
    /// When it did not work the last time, and how long to wait from then on.
    not: Option<(Instant, Duration)>,
}

impl Limits {
    fn may_ask(&self, now: Instant) -> Result<(), String> {
        let left = self.not.and_then(|(at, pause)| pause.checked_sub(now.saturating_duration_since(at))).filter(|left| !left.is_zero());
        left.map_or(Ok(()), |left| Err(format!("that did not work just now. Try again in {} seconds", left.as_secs() + 1)))
    }

    fn asked(&mut self, now: Instant, worked: bool) {
        let [first, last] = PAUSES;
        let pause = self.not.map_or(first, |(_, pause)| (pause * 2).min(last));
        self.not = (!worked).then_some((now, pause));
    }

    fn one_more(&mut self) -> Result<(), String> {
        if self.new >= MOST_NEW {
            return Err("you made many new profiles just now. Close Chatty and open it again to make more".into());
        }
        self.new += 1;
        Ok(())
    }
}

/// Where Chatty's programs are.
#[derive(Clone, Debug)]
struct Programs {
    /// This process runs the locked one.
    runs_locked: bool,
    /// This process runs the locked one, or the one installed for you.
    installed: bool,
    /// The locked one, if there is one.
    locked: Option<PathBuf>,
    /// That one is older than this one, or it can't be told.
    older: bool,
    /// Where the one installed for you is, or would be.
    own: Option<PathBuf>,
}

impl Programs {
    fn now() -> Programs {
        let locked = lockdown::locked();
        Programs {
            runs_locked: lockdown::running_locked(),
            installed: install::installed(),
            older: locked.as_deref().is_some_and(|program| !version_in(program).is_some_and(|version| Some(version) >= own_version())),
            locked,
            own: Place::here().map(|place| place.program),
        }
    }
}

impl Starts {
    /// `arguments`: what this Chatty was started with.
    pub fn new(arguments: &[OsString]) -> Starts {
        Starts { home: home_in(arguments), next: Mutex::new(None), limits: Mutex::default() }
    }

    /// Do what a button asks for. Turning Chatty Guard on or off takes as long as you take to answer Windows.
    pub fn answer(&self, asked: StartAsks) -> StartSays {
        let done = self.one_at_a_time().and_then(|mut next| match asked {
            StartAsks::Guard(on) => {
                super::lock(&self.limits).may_ask(Instant::now())?;
                let done = guard(on, Programs::now, run);
                super::lock(&self.limits).asked(Instant::now(), done.is_ok());
                *next = done?;
                Ok(next.is_some())
            }
            StartAsks::Profile { name, new } => {
                let command = profile(self.home.as_deref(), &name, new)?;
                if new {
                    super::lock(&self.limits).one_more()?;
                }
                let program = std::env::current_exe().map_err(|e| format!("cannot find Chatty's program: {e}"))?;
                start(&program, &command).map_err(|e| format!("cannot start another Chatty: {e}"))?;
                Ok(false)
            }
            StartAsks::Setup(_) => Err("that is not for a button".into()), // (the launcher does it itself)
        });
        done.map_or_else(|why| StartSays::Not { why }, |restarts| StartSays::Done { restarts })
    }

    /// Whether another Chatty is to take the place of this one, which has to end for that.
    pub fn restarts(&self) -> bool {
        self.next.try_lock().is_ok_and(|next| next.is_some())
    }

    fn one_at_a_time(&self) -> Result<MutexGuard<'_, Option<Next>>, String> {
        let next = match self.next.try_lock() {
            Ok(next) => next,
            Err(TryLockError::Poisoned(next)) => next.into_inner(),
            Err(TryLockError::WouldBlock) => return Err("Chatty is still busy with what you asked before".into()),
        };
        match *next {
            Some(_) => Err("Chatty is about to close and open again".into()),
            None => Ok(next),
        }
    }

    /// Once all parts of this Chatty have ended: start the one that takes its place, if [`answer`](Starts::answer) said that it
    /// restarts. It runs on by itself. `arguments`: what this Chatty was started with.
    pub fn go_on(&self, arguments: &[OsString]) -> io::Result<()> {
        let next = self.next.lock().unwrap_or_else(|e| e.into_inner()).take();
        next.map_or(Ok(()), |next| start(&next.program, &again(next.agreed, arguments)))
    }
}

/// Turn on what Chatty Guard needs an administrator for, or off, by the command for it. Gives the Chatty to go on as, if it is
/// another one now.
fn guard(on: bool, programs: impl Fn() -> Programs, run: impl Fn(&[&str]) -> Result<(), String>) -> Result<Option<Next>, String> {
    let before = programs();
    if !before.installed {
        return Err("this Chatty is not installed. Install it first, then its program can be locked".into());
    }
    let locked = |programs: Programs| programs.locked.map(|program| Next { program, agreed: true });
    if on {
        // (A locked one that is newer, or the same, stays as it is. In place of an older one this one comes, for which Windows asks
        // you: nobody goes back to an older Chatty without a word.)
        if before.runs_locked || before.locked.is_none() || before.older {
            let done = run(&["guard", "lock", "--yes"]);
            if before.runs_locked {
                return done.map(|()| None);
            }
            // (it is in its place before the menu leads to it, which can fail)
            done.map_err(|why| {
                let now = programs();
                let is_in_place = now.locked.is_some() && !now.older;
                if is_in_place {
                    format!("Chatty's program is locked now, but {why}")
                } else {
                    why
                }
            })?;
        }
        let now = programs();
        if now.older {
            return Err("the locked Chatty is still an older one".into());
        }
        return locked(now).map(Some).ok_or_else(|| "Chatty's program is still not locked".into());
    }
    run(&["guard", "lock", "--undo", "--yes"])?;
    if programs().locked.is_some() {
        return Err("Chatty's program is still locked".into());
    }
    // The locked one still runs here, but its file is no more where it was: no part of it could be started again.
    match before.own.filter(|_| before.runs_locked) {
        Some(program) => Ok(Some(Next { program, agreed: false })),
        None => Ok(None),
    }
}

type Version = [u32; 3];

fn version(text: &str) -> Option<Version> {
    let numbers: Vec<u32> = text.split('.').map(|number| number.parse().ok()).collect::<Option<_>>()?;
    numbers.try_into().ok()
}

fn own_version() -> Option<Version> {
    version(env!("CARGO_PKG_VERSION"))
}

/// The version of the Chatty at `program`, which is in every one (see `cli`). None: it has none, or more than one.
fn version_in(program: &Path) -> Option<Version> {
    version_of(&std::fs::read(program).ok()?)
}

fn version_of(program: &[u8]) -> Option<Version> {
    const BEFORE: &[u8] = b"chatty-version=";
    let mut found = None;
    for at in program.windows(BEFORE.len()).enumerate().filter(|(_, bytes)| *bytes == BEFORE).map(|(at, _)| at + BEFORE.len()) {
        let text = &program[at..program.len().min(at + 32)];
        let end = text.iter().position(|&byte| byte == b';');
        // (this code has the words, too, with no version after them)
        let Some(is) = end.and_then(|end| version(std::str::from_utf8(&text[..end]).ok()?)) else { continue };
        if found.replace(is).is_some_and(|before| before != is) {
            return None;
        }
    }
    found
}

/// What opens the profile `name` of the Chatty folder `home`, or makes it.
fn profile(home: Option<&OsStr>, name: &str, new: bool) -> Result<Vec<OsString>, String> {
    if new || name != profiles::DEFAULT {
        profiles::check_name(name)?;
    }
    let command = if new { &["profile", "create", name][..] } else { &["--profile", name] };
    let home = home.into_iter().flat_map(|home| [OsStr::new("--home"), home]);
    Ok(home.chain(command.iter().map(OsStr::new)).map(OsStr::to_owned).collect())
}

/// The Chatty folder that these arguments name.
pub(super) fn home_in(arguments: &[OsString]) -> Option<OsString> {
    let at = arguments.iter().position(|argument| argument == "--home");
    let joined = || arguments.iter().find_map(|argument| argument.to_str()?.strip_prefix("--home=").map(OsString::from));
    at.and_then(|at| arguments.get(at + 1).cloned()).or_else(joined)
}

/// What the next Chatty is started with, so that it opens what this one had open: what this one made is there now.
fn again(agreed: bool, arguments: &[OsString]) -> Vec<OsString> {
    let mut all: Vec<OsString> = agreed.then(|| AGREED.into()).into_iter().collect();
    // (what this one was told of a yes holds no more once you turned protection off)
    let mut rest = arguments.iter().skip_while(|argument| *argument == AGREED);
    let mut makes = false;
    while let Some(argument) = rest.next() {
        match argument.to_str() {
            Some("--home" | "--profile" | "--max-file-size") => all.extend([argument].into_iter().chain(rest.next()).cloned()),
            Some("setup") if !makes => {}
            Some("profile") if !makes => makes = true,
            Some("create") if makes && !all.iter().any(|before| before == "--profile") => {
                all.extend(rest.next().into_iter().flat_map(|name| ["--profile".into(), name.clone()]));
            }
            _ => all.push(argument.clone()),
        }
    }
    all
}

/// Chatty's own program at `program`, with no window of a terminal, and nothing of ours to read from or write to.
fn chatty(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, install::CREATE_NO_WINDOW);
    command
}

fn spawn(command: &mut Command) -> io::Result<Child> {
    let child = crate::hardening::spawn(command)?;
    #[cfg(windows)]
    super::dialog::may_come_to_front(child.id());
    Ok(child)
}

/// Start it, and leave it to itself.
fn start(program: &Path, arguments: &[OsString]) -> io::Result<()> {
    spawn(chatty(program).args(arguments)).map(drop)
}

/// Run a command of this Chatty, and wait for how it ends. An error says why it did not work.
fn run(arguments: &[&str]) -> Result<(), String> {
    let program = std::env::current_exe().map_err(|e| format!("cannot find Chatty's program: {e}"))?;
    let cannot = |e: io::Error| format!("cannot start Chatty's program for it: {e}");
    let mut child = spawn(chatty(&program).args(arguments).stderr(Stdio::piped())).map_err(cannot)?;
    let mut written = Vec::new();
    if let Some(mut errors) = child.stderr.take() {
        let _ = errors.by_ref().take(MOST_WRITTEN).read_to_end(&mut written);
        let _ = io::copy(&mut errors, &mut io::sink()); // so that it never waits for us
    }
    match child.wait().map_err(cannot)? {
        status if status.success() => Ok(()),
        status => Err(reason(&String::from_utf8_lossy(&written)).unwrap_or_else(|| format!("Chatty's program for it ended with {status}"))),
    }
}

/// Why a command failed, in one line, from what it wrote. None: it says nothing.
fn reason(written: &str) -> Option<String> {
    if written.contains("(os error 1223)") {
        return Some("Windows got no yes from you, so Chatty has no administrator rights for it".into());
        // ERROR_CANCELLED
    }
    // What it warned of before is why it stopped, where it would have asked you.
    let risks = written.lines().filter_map(|line| line.strip_prefix("  - "));
    let error = written.rfind("error: ").filter(|&at| at == 0 || written[..at].ends_with('\n'));
    let error = error.map(|at| &written[at + "error: ".len()..]).or_else(|| written.lines().rfind(|line| !line.trim().is_empty()))?;
    let all: Vec<&str> = risks.chain([error]).collect();
    let line = all.join("; ").split_whitespace().collect::<Vec<_>>().join(" ");
    Some(protocol::printable(&line, MOST_SHOWN)).filter(|line| !line.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Chatty's programs before a command and after it.
    fn programs(runs_locked: bool, before: bool, after: bool) -> [Programs; 2] {
        [before, after].map(|locked| Programs {
            runs_locked,
            installed: true,
            locked: locked.then(|| "/locked/chatty".into()),
            older: false,
            own: Some("/own/chatty".into()),
        })
    }

    /// What [`guard`] gives, and the commands that it ran, which end like this.
    fn guarded(on: bool, [before, after]: [Programs; 2], ends: Result<(), &str>) -> (Result<Option<Next>, String>, Vec<String>) {
        let ran = RefCell::new(Vec::new());
        let now = || if ran.borrow().is_empty() { before.clone() } else { after.clone() };
        let run = |command: &[&str]| {
            ran.borrow_mut().push(command.join(" "));
            ends.map_err(str::to_owned)
        };
        let done = guard(on, now, run);
        (done, ran.into_inner())
    }

    const LOCK: &str = "guard lock --yes";
    const UNDO: &str = "guard lock --undo --yes";

    #[test]
    fn a_chatty_that_was_locked_goes_on_as_the_locked_one_and_that_one_stays() {
        let locked = Next { program: "/locked/chatty".into(), agreed: true };
        assert_eq!(guarded(true, programs(false, false, true), Ok(())), (Ok(Some(locked.clone())), vec![LOCK.into()]));
        assert_eq!(guarded(true, programs(true, true, true), Ok(())), (Ok(None), vec![LOCK.into()]), "no loop");
        // Another one is locked already, perhaps a newer: this one doesn't take its place.
        assert_eq!(guarded(true, programs(false, true, true), Ok(())), (Ok(Some(locked.clone())), vec![]));
        // An older one: Windows asks before this one takes its place, and without your yes there is no way back to that.
        let older = |after| programs(false, true, true).map(|programs| Programs { older: after, ..programs });
        let [before, after] = [older(true), older(false)].map(|[programs, _]| programs);
        assert_eq!(guarded(true, [before.clone(), after], Ok(())), (Ok(Some(locked)), vec![LOCK.into()]));
        assert_eq!(guarded(true, [before.clone(), before.clone()], Err("no")).0, Err("no".into()));
        assert!(guarded(true, [before.clone(), before], Ok(())).0.is_err());
        assert!(guarded(true, programs(false, false, false), Ok(())).0.is_err());
    }

    #[test]
    fn a_chatty_that_is_no_more_locked_goes_on_as_your_own() {
        let own = Next { program: "/own/chatty".into(), agreed: false };
        assert_eq!(guarded(false, programs(true, true, false), Ok(())), (Ok(Some(own)), vec![UNDO.into()]));
        // One that runs from elsewhere is where it was.
        assert_eq!(guarded(false, programs(false, true, false), Ok(())), (Ok(None), vec![UNDO.into()]));
        assert_eq!(guarded(false, programs(false, false, false), Ok(())), (Ok(None), vec![UNDO.into()]));
        assert!(guarded(false, programs(true, true, true), Ok(())).0.is_err());
    }

    #[test]
    fn what_did_not_work_restarts_nothing_and_says_why() {
        for (on, programs) in
            [(true, programs(false, false, false)), (true, programs(true, true, true)), (false, programs(true, true, true))]
        {
            assert_eq!(guarded(on, programs, Err("no")).0, Err("no".into()));
        }
        let halfway = guarded(true, programs(false, false, true), Err("the menu can't be changed")).0;
        assert_eq!(halfway, Err("Chatty's program is locked now, but the menu can't be changed".into()));
    }

    #[test]
    fn a_chatty_that_is_not_installed_changes_nothing() {
        for on in [true, false] {
            let elsewhere = programs(false, false, false).map(|programs| Programs { installed: false, ..programs });
            let (done, ran) = guarded(on, elsewhere, Ok(()));
            assert!(done.unwrap_err().contains("not installed") && ran.is_empty());
        }
    }

    #[test]
    fn one_thing_is_started_at_a_time_and_nothing_once_it_restarts() {
        let starts = Starts::new(&[]);
        let asked = || starts.answer(StartAsks::Profile { name: "not a name".into(), new: false });
        let why = |says| match says {
            StartSays::Not { why } => why,
            done => panic!("{done:?}"),
        };
        assert!(why(asked()).contains("does not work"));
        let mut next = starts.next.lock().unwrap();
        assert!(why(asked()).contains("still busy"));
        *next = Some(Next { program: "/missing/chatty".into(), agreed: true });
        drop(next);
        assert!(why(asked()).contains("about to close"));
        assert!(starts.go_on(&[]).is_err(), "there is no such program");
        assert!(starts.go_on(&[]).is_ok(), "once");
    }

    #[test]
    fn only_a_profiles_name_comes_into_a_command() {
        assert_eq!(profile(None, "work", false), Ok(words(&["--profile", "work"])));
        assert_eq!(profile(None, "work", true), Ok(words(&["profile", "create", "work"])));
        assert_eq!(profile(None, "default", false), Ok(words(&["--profile", "default"])));
        assert_eq!(profile(Some("/h h".as_ref()), "a", true), Ok(words(&["--home", "/h h", "profile", "create", "a"])));
        for bad in ["", "--home", "-x", "a b", "..", "a\"b", "Work"] {
            assert!(profile(None, bad, false).is_err() && profile(None, bad, true).is_err(), "{bad}");
        }
        assert!(profile(None, "default", true).is_err());
        assert_eq!(home_in(&words(&["--home", "/h", "chat"])), Some("/h".into()));
        assert_eq!(home_in(&words(&[AGREED, "--home=/h"])), Some("/h".into()));
        assert_eq!(home_in(&words(&["--profile", "work"])), None);
        assert_eq!(home_in(&words(&["--home"])), None);
    }

    #[test]
    fn the_next_chatty_opens_what_this_one_had_open() {
        for (was, is) in [
            (&[][..], &[][..]),
            (&["chat", "--offline"], &["chat", "--offline"]),
            (&["--home", "setup", "setup"], &["--home", "setup"]),
            (&["--home", "/h", "profile", "create", "work"], &["--home", "/h", "--profile", "work"]),
            (&["profile", "create", "setup"], &["--profile", "setup"]),
            (&["--profile", "profile", "chat"], &["--profile", "profile", "chat"]),
            (&[AGREED, "--profile", "work"], &["--profile", "work"]),
        ] {
            assert_eq!(again(false, &words(was)), words(is), "{was:?}");
            assert_eq!(again(true, &words(was)), words(&[&[AGREED], is].concat()), "{was:?}");
            let shown = |arguments: &[&str]| crate::cli::may_chat(&arguments.iter().map(|&a| a.to_owned()).collect::<Vec<_>>());
            assert!(shown(was) && shown(is), "{was:?}");
        }
    }

    #[test]
    fn the_reason_is_one_short_line_that_a_person_understands() {
        let refused = "error: Windows did not give administrator rights: Operace byla zrušena. (os error 1223)\r\n";
        assert!(reason(refused).unwrap().starts_with("Windows got no yes from you"));
        assert_eq!(reason("Warning: swap\nerror: cannot copy Chatty:\n  disk full\n").unwrap(), "cannot copy Chatty: disk full");
        assert_eq!(reason("Warning: this\n  - a tool runs\nerror: stopped\n").unwrap(), "a tool runs; stopped");
        assert_eq!(reason("chatty: it was changed\n\n").unwrap(), "chatty: it was changed");
        assert_eq!(reason("an error: of another kind").unwrap(), "an error: of another kind");
        assert_eq!(reason("error: \u{1b}[2Ja\u{202e}b").unwrap(), "\u{fffd}[2Ja\u{fffd}b");
        assert_eq!(reason(&"a".repeat(9999)).unwrap().chars().count(), MOST_SHOWN + 1);
        assert_eq!([reason(""), reason(" \n"), reason("error: ")], [None, None, None]);
    }

    #[test]
    fn a_no_is_not_followed_by_the_next_question_at_once() {
        let (mut limits, begun) = (Limits::default(), Instant::now());
        let after = |seconds| begun + Duration::from_secs(seconds);
        assert!(limits.may_ask(begun).is_ok());
        limits.asked(begun, false);
        assert!(limits.may_ask(after(4)).unwrap_err().contains("in 2 seconds") && limits.may_ask(after(5)).is_ok());
        limits.asked(after(5), false);
        assert!(limits.may_ask(after(14)).is_err() && limits.may_ask(after(15)).is_ok());
        (0..99).for_each(|_| limits.asked(after(20), false));
        assert!(limits.may_ask(after(79)).is_err() && limits.may_ask(after(80)).is_ok());
        limits.asked(after(80), true);
        assert!(limits.may_ask(after(80)).is_ok());
        // Nor are there new profiles without end.
        (0..MOST_NEW).for_each(|_| limits.one_more().unwrap());
        assert!(limits.one_more().is_err());
    }

    #[test]
    fn the_version_of_a_program_is_read_from_it() {
        let is = |text: &str| version_of(text.as_bytes());
        assert_eq!(is("..chatty-version=\0chatty-version=0.7.12;.."), Some([0, 7, 12]));
        assert!(is("chatty-version=0.10.0;") > is("chatty-version=0.9.9;"));
        for none in [
            "",
            "chatty-version=",
            "chatty-version=1.2;",
            "chatty-version=1.2.x;",
            "chatty-version=1.2.3",
            "chatty-version=1.2.3;chatty-version=1.2.4;",
        ] {
            assert_eq!(is(none), None, "{none}");
        }
        assert!(own_version().is_some());
    }

    /// The part with your keys can ask for as much as it likes.
    #[test]
    fn nothing_starts_without_a_click_or_key_in_the_window_and_one_thing_for_each() {
        use super::super::super::channel::pair;
        use super::super::super::wire::WindowAsks;
        use super::super::{lanes, Dialogs, Launcher, OfWindow, Pids, Serving};
        use std::sync::{mpsc, Arc};
        let [(network, _a), (window, clicks), (checks, _b)] = std::array::from_fn(|_| pair().unwrap());
        let (started, starts) = mpsc::channel();
        let start = Box::new(move |asked| {
            started.send(asked).unwrap();
            StartSays::Done { restarts: false }
        });
        let dialogs = Dialogs { pick: Box::new(|| Ok(None)), confirm: Box::new(|_| Ok(false)), own: Vec::new() };
        let (serves, asks) = lanes().unwrap();
        let window = OfWindow { window: Arc::new(window), checks, dialogs, start };
        let _serving = Serving::beside(serves, network, None, Pids::default(), Some(window)).unwrap();
        let launcher = Launcher::beside(asks, true).unwrap();
        assert!(launcher.guard(false).unwrap_err().contains("no click") && launcher.open_profile("work", true).is_err());
        assert!(starts.try_recv().is_err());
        clicks.send(&WindowAsks::Used, None).unwrap();
        assert_eq!(launcher.guard(true), Ok(false));
        assert_eq!(starts.try_recv(), Ok(StartAsks::Guard(true)));
        assert!(launcher.guard(true).is_err() && starts.try_recv().is_err());

        // What the first run needs, the launcher does itself, and only for a Chatty folder. No button is for that.
        let missing = std::env::temp_dir().join("chatty-is-not-there");
        assert!(launcher.make_address(&missing, 7878).unwrap_err().contains("no folder for Chatty"));
        assert!(launcher.make_address(Path::new("here"), 7878).is_err() && starts.try_recv().is_err());
    }
}
