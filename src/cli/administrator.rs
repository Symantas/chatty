//! `chatty guard`, and everything that asks for administrator rights.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::hardening::harden_process;
use crate::keystore::{KeyStore, Protection};
use crate::{guard, install, lockdown};

use super::*;

pub(super) const GUARD_EXPLANATION: &str = "\
Chatty's kernel guard runs inside the operating system's kernel (ring 0), like
the anti-cheat drivers some games load, but as a small eBPF program that the
kernel checks before it runs, so it cannot crash or slow down your computer.

While it is on, the kernel refuses every other program, even one with
administrator rights, that wants to debug or profile Chatty or open its
memory, where your keys and messages are while you chat. An administrator who
loads kernel code of their own, or uses kernel probes, can still get past it.
It reads no files, watches no other program and sends nothing anywhere.

What will no longer work: Chatty does not start under a debugger or profiler
(gdb, strace, perf). And nobody can profile the whole computer in ways that
follow or copy the stack of every program (perf record -a -g), as Chatty's
would be among them. Everything else works as before.

It needs administrator rights once, to load: Chatty asks for them with sudo,
so you type your own password. Loading it changes no files, and it is gone at
the next restart or with 'chatty guard remove'.";

pub(super) const GUARD_COPY_EXPLANATION: &str = "\
Your programs can change the file Chatty runs from, so one of them could put
itself in its place. So Chatty first moves to a folder that only an
administrator can change: to /usr/local/bin/chatty. You start it as before.";

pub(super) const LOCK_EXPLANATION: &str = "\
Chatty's program is in a folder of yours, where malware running as you could
replace it with a fake that asks for your passphrase. Locked, it moves to a
folder that only an administrator can change. You are asked for administrator
rights now, and again each time you install a new version.

It cannot stop malware from changing your shortcuts, or malware that has
administrator rights itself. 'chatty guard lock --undo' moves Chatty back.";

pub(super) const GUARD_BOOT_EXPLANATION: &str = "\
With --boot, Chatty also installs a system service (/etc/systemd/system/chatty-guard.service)
that loads the guard at every start-up, until 'chatty guard remove'.";

pub(super) const BOOT_UNIT: &str = "/etc/systemd/system/chatty-guard.service";

pub(super) fn cmd_guard_watch(on: bool, store: &Arc<KeyStore>) -> Result<()> {
    if on {
        look_from_now_on(store);
    }
    unlock(store, true)?;
    store.set_watch(on)?;
    follow_permission(store)?;
    if on {
        println!("From now on Chatty looks at the programs running on this computer for ones that try to read it, while it is open.");
        println!("If one is running, it locks its screen, or closes. If one reaches for Chatty, it wipes its keys from memory and closes.");
        println!("What it sees stays on this computer.");
    } else {
        println!("Chatty no longer looks at the other programs on this computer. It still checks itself for debuggers and changed code.");
    }
    Ok(())
}

pub(super) fn cmd_guard_devices(on: bool, store: &Arc<KeyStore>) -> Result<()> {
    if on && !crate::hardware::supported() {
        return fail("Chatty cannot see this system's devices; it can on Windows and Linux");
    }
    unlock(store, true)?;
    store.set_devices(on)?;
    follow_permission(store)?;
    if on {
        println!("From now on, while it is open, Chatty looks at the devices connected to this computer.");
        println!(
            "It tells you about a new keyboard. If a device that can read this computer's memory appears, it wipes its keys and closes."
        );
        println!("What it sees stays on this computer. 'chatty guard' shows how well this computer is protected against such devices.");
    } else {
        println!("Chatty no longer looks at the devices connected to this computer.");
    }
    Ok(())
}

pub(super) fn cmd_guard(action: &GuardAction, store: &Arc<KeyStore>) -> Result<()> {
    match action {
        GuardAction::Status => guard_status(store),
        GuardAction::On { yes } => cmd_guard_on(*yes, store),
        GuardAction::Off => cmd_guard_off(store),
        GuardAction::Cover { state } => {
            let on = state == "on";
            change(store, |chosen| chosen.cover = on)?;
            println!("Your chats {} while another window is in front.", if on { "are covered" } else { "stay visible" });
            Ok(())
        }
        GuardAction::LockAfter { minutes } => {
            change(store, |chosen| chosen.lock_after = *minutes)?;
            match minutes {
                0 => println!("The chat window locks only when you lock it: Ctrl-L."),
                minutes => println!("The chat window locks after {minutes} minutes without a key or click."),
            }
            Ok(())
        }
        GuardAction::ClearAfter { minutes } => {
            change(store, |chosen| chosen.clear_after = *minutes)?;
            match minutes {
                0 => println!("Messages you read stay until the chat window locks or you quit."),
                minutes => println!("Messages go {minutes} minutes after you read them."),
            }
            Ok(())
        }
        GuardAction::Upgrade { file, sha256, allow_elsewhere, allow_older } => {
            guard_upgrade(file, sha256, *allow_elsewhere, *allow_older, store)
        }
        GuardAction::Install { yes, boot } => guard_install(*yes, *boot, store),
        GuardAction::Watch { state } => cmd_guard_watch(state == "on", store),
        GuardAction::Devices { state } => cmd_guard_devices(state == "on", store),
        GuardAction::Erase { state } => cmd_guard_erase(state == "on", store),
        GuardAction::Lock { yes, undo: false } => guard_lock(*yes, store),
        GuardAction::Lock { yes, undo: true } => guard_unlock(*yes, store),
        GuardAction::Remove { yes } => guard_remove(*yes, store),
    }
}

/// Change what your signed store says of how Chatty protects itself: that takes your passphrase.
fn change(store: &Arc<KeyStore>, change: impl FnOnce(&mut Protection)) -> Result<()> {
    unlock(store, true)?;
    Ok(store.change_protection(change)?)
}

/// What an administrator's part of Chatty is started with, before anything else.
pub(super) const AS_ADMINISTRATOR: &str = "--as-administrator";

/// The part of a command that runs with administrator rights, which Chatty starts itself (as does the
/// system, for the kernel guard). It knows nothing of a Chatty folder: what is in one, any program of
/// yours can have put there, and with these rights it could reach much further.
pub(super) fn as_administrator(args: &[String]) -> i32 {
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        _ if cfg!(unix) && !is_root() => fail("only an administrator can do this. Chatty asks for these rights itself: chatty guard on"),
        // The copy that runs this is in its place already.
        ["lock"] => {
            guard::current_exe().map_err(|e| CliError::Message(e.0)).and_then(|exe| lockdown::close(&exe).map_err(CliError::Message))
        }
        ["install"] => load_guard(false),
        ["install", "--boot"] => load_guard(true),
        ["remove"] => unload_guard(),
        #[cfg(windows)]
        ["unlock"] => lockdown::locked()
            .ok_or_else(|| CliError::Message("Chatty is not locked".into()))
            .and_then(|target| lockdown::remove(&target).map_err(CliError::Message)),
        _ => fail("this is for Chatty itself"),
    };
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(super) fn guard_status(store: &KeyStore) -> Result<()> {
    await_permission(store);
    harden_process(); // this process is protected like any other Chatty command
    println!("Kernel guard (ring 0): {}", guard::status());
    if let Some(reason) = guard::unsupported_reason() {
        println!("  {reason}");
    }
    if guard::held() {
        println!("  each Chatty holds on to it: removed by someone, it still protects that Chatty until it closes");
    }
    if lockdown::running_locked() {
        println!("Program file: locked, only an administrator can change it");
    } else if let Some(locked) = lockdown::locked() {
        println!("Program file: this is not the locked Chatty, which is {}", locked.display());
    } else {
        println!("Program file: other programs of yours can replace it ('chatty guard on' stops that)");
    }
    println!("Every layer:");
    crate::layers::all(store, crate::layers::Shown::Nowhere).iter().for_each(|layer| println!("  {layer}"));
    if store.protection().is_err() {
        println!("  {}: known once you unlock Chatty; the chat names what is missing", crate::layers::ONCE_UNLOCKED);
    }
    println!("Inside Chatty:");
    if crate::integrity::watching() {
        let debugging = if crate::integrity::allow_debugging() {
            " (debugger, tool, open-memory and code-change checks off: a build for debugging)"
        } else {
            ""
        };
        println!(
            "  tamper watchdog: on, every 2 seconds: debuggers, {} regions of code, injected code, keys{debugging}",
            crate::integrity::code_regions()
        );
        if crate::integrity::watching_others() {
            println!(
                "  known memory tools ({} listed, plus {}): lock the chat window if running anywhere on this computer, or stop Chatty",
                crate::integrity::KNOWN_TOOLS.len(),
                crate::integrity::EXTRA_TOOLS
            );
            if cfg!(target_os = "linux") {
                println!("  other processes holding Chatty's memory open (/proc/<pid>/mem): stop Chatty");
            } else if cfg!(windows) {
                println!("  other programs holding a handle to Chatty with memory access: stop Chatty");
            }
            if let Some(what) = crate::integrity::not_inspected() {
                println!("  not fully checked: {what}");
            }
        } else {
            println!("  other programs on this computer: not looked at ('chatty guard watch on' allows it)");
        }
        if cfg!(target_os = "linux") {
            println!("  Chatty's code in memory: compared with its program and library files on disk");
        } else if cfg!(windows) {
            println!("  injected threads, executable memory no file backs, new DLLs: stop Chatty");
            println!("  code of Chatty and every loaded DLL (system DLLs too): hashed, hooks stop Chatty");
        }
        println!("  when Chatty stops: keys wiped from memory, exit status {}", crate::integrity::TAMPER_EXIT);
        println!("  your key on the disk: stays, unless you chose otherwise ('chatty guard erase on')");
    }
    if let Err(why) = crate::integrity::working() {
        println!("  tamper watchdog: NOT WORKING, so Chatty does not unlock your keys: {why}");
    }
    if crate::locked::guarded() {
        let swap_risk = crate::locked::swap_risk();
        let in_ram = if swap_risk.is_none() { "locked in RAM, " } else { "" };
        println!("  your identity key, chat keys and contact list key: in guarded memory (guard pages, {in_ram}unreadable between uses, tamper-checked)");
        if let Some(risk) = swap_risk {
            println!("    but {risk}");
        }
        if let Some(extra) = crate::locked::extra_protection() {
            println!("  those keys, too: {extra}");
            if let Some(count) = crate::locked::extra_protection_limit() {
                println!(
                    "    but only for {count} keys at a time here, as your system limits how much memory a program may lock \
                     (see 'ulimit -l'); any further ones have only the protections above"
                );
            }
        }
    } else {
        println!("  your identity key: tamper-checked (no page protection on this system)");
    }
    if cfg!(target_os = "linux") {
        println!("  other programs of yours: cannot debug Chatty or read its memory; no core dumps");
    } else if cfg!(windows) {
        println!("  other programs of yours: may not open Chatty's memory or threads; no generated or hook code");
        println!("  DLLs: once Chatty runs, only those signed by Microsoft are loaded");
    } else if cfg!(unix) {
        println!("  core dumps: off");
    }
    if crate::hardware::supported() {
        println!("This computer:");
        println!("  its devices: looked at while Chatty is open, unless you turned that off ('chatty guard devices off')");
        for safeguard in crate::hardware::safeguards() {
            match safeguard.on {
                Some(true) => println!("  {}: on. It {}", safeguard.name, safeguard.why),
                Some(false) => println!("  {}: OFF. When on, it {}. To turn it on: {}", safeguard.name, safeguard.why, safeguard.how),
                None => println!("  {}: this system does not say", safeguard.name),
            }
        }
    }
    #[cfg(target_os = "linux")]
    if is_root() && Path::new(guard::PIN_DIR).exists() {
        match guard::report(Path::new(guard::PIN_DIR)) {
            Ok(report) => {
                println!("Refused by the kernel guard since it loaded: {}", report.denied_total);
                for r in report.recent.iter().rev().take(10) {
                    let target = match r.target_pid {
                        0 => String::new(), // the whole computer
                        pid => format!(" on Chatty (pid {pid})"),
                    };
                    println!("  {}s after boot: {} (pid {}) tried to {}{target}", r.seconds, r.attacker, r.attacker_pid, r.what);
                }
            }
            Err(e) => println!("(cannot read the guard's record: {e})"),
        }
    }
    Ok(())
}

/// Before anything that ends in administrator rights: close this process to your
/// other programs, as before a passphrase. What it hands over then (the program,
/// its SHA-256, the command) is what you agree to. As root there is no one to
/// close it to: ordinary programs cannot reach it.
///
/// It cannot undo what was done to Chatty before this, as it started: that is
/// like replacing Chatty's file, which only a locked one is safe from.
pub(super) fn protect_before_administrator(store: &KeyStore) -> Result<()> {
    if is_root() {
        return Ok(());
    }
    await_permission(store);
    #[cfg(target_os = "linux")]
    go_on_in_fresh_memory()?;
    harden_process();
    if let Some(pid) = crate::hardening::tracer() {
        return fail(format!("another program (process {pid}) is tracing Chatty, so it does not ask for administrator rights"));
    }
    let mut risks = crate::integrity::startup_risks();
    risks.retain(|risk| !risk.starts_with("/etc/")); // only root can change those, and they are in root's programs too
    ask_about(risks, "Ask for administrator rights anyway?", "stopped: nothing changed")
}

/// Go on in a child process, closed to your other programs from its first
/// moment; this one only waits for it, and exits as it does. A program that
/// opened this one's memory before it was closed can use it still, but the
/// child's memory is another.
///
/// (The child has no watchdog: that needs its memory open to itself. It is
/// there for one question and one command.)
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) fn go_on_in_fresh_memory() -> Result<()> {
    let cannot = |what: &str| CliError::Message(format!("cannot {what}: {}", std::io::Error::last_os_error()));
    // SAFETY: prctl takes plain integers. Nothing has started a thread yet, so the child of fork
    // is whole, and may do anything.
    let child = unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 {
            return Err(cannot("close Chatty to other programs"));
        }
        libc::fork()
    };
    match child {
        -1 => Err(cannot("start a process")),
        0 => Ok(()),
        child => {
            let mut status = 0;
            // SAFETY: waits for our own child, and writes its status into an integer of ours.
            while unsafe { libc::waitpid(child, &mut status, 0) } == -1 {
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return Err(cannot("wait for Chatty"));
                }
            }
            std::process::exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) })
        }
    }
}

/// The menu entry and the link in your folders are yours to change: as root,
/// locking stays out of them, as your other programs could lead it elsewhere.
pub(super) fn refuse_root_in_your_folders(place: &install::Place) -> Result<()> {
    for file in [&place.program, &place.entry] {
        let folder = file.ancestors().skip(1).find(|folder| folder.exists()).unwrap_or(Path::new("/"));
        if is_root() && lockdown::changeable_by_others(folder)?.is_some() {
            return fail("run this as yourself, without sudo: Chatty asks for administrator rights when it needs them");
        }
    }
    Ok(())
}

/// `chatty guard lock`: see `lockdown`.
pub(super) fn guard_lock(yes: bool, store: &KeyStore) -> Result<()> {
    let target = lockdown::program().ok_or_else(|| CliError::Message("this system does not say where programs go".into()))?;
    if lockdown::running_locked() && !lockdown::closed(&target) {
        // Locked by an older Chatty, or someone changed it since.
        protect_before_administrator(store)?;
        #[cfg(target_os = "linux")]
        if let Err(why) = lockdown::sums::check(&target) {
            println!("Chatty's program is locked, but {why}.");
        }
        elevate(&target, &["lock"], false)?;
        println!("That is corrected. Close this Chatty and open it again.");
        return Ok(());
    }
    if lockdown::running_locked() {
        println!("Chatty is locked: only an administrator can change {}", target.display());
        return Ok(());
    }
    protect_before_administrator(store)?;
    // Read now, before you are asked: what is locked is the Chatty you agree with, whatever is put in its file meanwhile.
    let program = running_program()?;
    let place = install::Place::here().ok_or_else(|| CliError::Message("this system does not say where your programs go".into()))?;
    refuse_root_in_your_folders(&place)?;
    let locked = || lockdown::locked().is_some_and(|locked| lockdown::holds(&locked, &program) && lockdown::closed(&locked));
    if !locked() {
        if !yes {
            println!("{LOCK_EXPLANATION}\n");
            if !confirm("Lock Chatty's program?")? {
                println!("Nothing changed.");
                return Ok(());
            }
        }
        #[cfg(windows)]
        lockdown::put(&program, &target).map_err(CliError::Message)?;
        #[cfg(not(windows))]
        {
            run_copy_as_root(&program, &in_place_of_the_old(), true)?;
        }
        if !locked() {
            return fail(format!("{} is not the program you agreed to", target.display()));
        }
    }
    place.lead_to(&target).map_err(CliError::Message)?;
    println!("Close this Chatty and open it again (in a new terminal): that is the locked one, {}", target.display());
    Ok(())
}

/// What a new locked program does first. The kernel guard knows Chatty by its file, so a new one needs it loaded again.
#[cfg(not(windows))]
fn in_place_of_the_old() -> Vec<&'static str> {
    match (guard::status().loaded(), Path::new(BOOT_UNIT).exists()) {
        (_, true) => vec!["install", "--boot"],
        (true, false) => vec!["install"],
        (false, false) => vec!["lock"],
    }
}

/// `chatty guard upgrade`: the locked Chatty, which only an administrator can have changed, puts a new
/// version in its own place. The new one may be in a folder of yours, so it is not run from there: it is
/// read once, and must have the SHA-256 that the release on GitHub lists for its version. This Chatty gets
/// that list itself: the installer runs in your shell, where other programs of yours can change what it does.
/// The administrator's part checks it again, on a copy that nobody else can change.
pub(super) fn guard_upgrade(file: &Path, sha256: &str, allow_elsewhere: bool, allow_older: bool, store: &KeyStore) -> Result<()> {
    if !lockdown::running_locked() {
        return fail("only a locked Chatty upgrades itself this way. To lock this one: chatty guard on");
    }
    protect_before_administrator(store)?;
    let cannot = |why: String| CliError::Message(format!("cannot read {}: {why}", file.display()));
    let info = std::fs::metadata(file).map_err(|e| cannot(e.to_string()))?;
    if !info.is_file() || info.len() > MOST_PROGRAM {
        return Err(cannot("it is not a program".into()));
    }
    let program = std::fs::read(file).map_err(|e| cannot(e.to_string()))?;
    let is = hex::encode(crate::crypto::sha256(&program));
    if !is.eq_ignore_ascii_case(sha256) {
        return fail(format!("{} is not the program it should be: nothing was changed", file.display()));
    }
    let version = written_version(&program);
    let shown = version.map_or("a version that it does not say".into(), |[a, b, c]| format!("{a}.{b}.{c}"));
    let this = env!("CARGO_PKG_VERSION");
    if !allow_older && version < parse_version(this) {
        return fail(format!("that is Chatty {shown}, older than this one, {this}: nothing was changed. If you want it: --allow-older"));
    }
    let target = lockdown::program().unwrap_or_default();
    if lockdown::holds(&target, &program) && lockdown::closed(&target) {
        println!("This version is locked already.");
        return Ok(());
    }
    if allow_elsewhere {
        println!("Warning: nobody has checked that this is one of Chatty's releases. SHA-256: {is}");
    } else if let Err(why) = is_released(&is, version) {
        return fail(format!(
            "this is not known to be one of Chatty's releases ({why}): nothing was changed. If you built it yourself, or trust it as it is: --allow-elsewhere"
        ));
    }
    println!("Upgrading the locked Chatty {this} to {shown}.");
    #[cfg(windows)]
    lockdown::put(&program, &target).map_err(CliError::Message)?;
    #[cfg(not(windows))]
    let done = run_copy_as_root(&program, &in_place_of_the_old(), true);
    #[cfg(windows)]
    let done: Result<()> = Ok(());
    if !lockdown::holds(&target, &program) {
        done?;
        return fail(format!("{} is not the new version", target.display()));
    }
    println!("The locked Chatty is the new version: {}", target.display());
    // The program is moved first. Then it closes itself to your other programs, and loads its kernel guard.
    if let Err(why) = done {
        eprintln!("warning: but it is not fully protected yet ({why}). To try again: chatty guard on");
    }
    Ok(())
}

/// No program of Chatty's is larger.
const MOST_PROGRAM: u64 = 512 << 20;

/// The version written in a program of Chatty's (`cli::VERSION`), which is not run for it.
pub(super) fn written_version(program: &[u8]) -> Option<[u32; 3]> {
    const NAME: &[u8] = b"chatty-version=";
    let mut places = program.windows(NAME.len()).enumerate().filter(|(_, bytes)| *bytes == NAME);
    places.find_map(|(at, _)| {
        let rest = &program[at + NAME.len()..];
        let end = rest.iter().take(40).position(|byte| *byte == b';')?;
        parse_version(std::str::from_utf8(&rest[..end]).ok()?)
    })
}

fn parse_version(text: &str) -> Option<[u32; 3]> {
    let digits = |part: &str| if part.starts_with('+') { None } else { part.parse().ok() };
    text.split('.').map(digits).collect::<Option<Vec<u32>>>()?.try_into().ok()
}

/// Whether GitHub lists a program with this SHA-256 for this system in Chatty's release `version`.
fn is_released(sha256: &str, version: Option<[u32; 3]>) -> std::result::Result<(), String> {
    let [a, b, c] = version.ok_or("it does not say its version")?;
    // These choose whom a download trusts, and any program of yours can set them.
    if let Some(name) = ["SSL_CERT_FILE", "SSL_CERT_DIR"].into_iter().find(|name| std::env::var_os(name).is_some()) {
        return Err(format!("the variable {name} would choose who vouches for GitHub: unset it"));
    }
    let url = format!("https://github.com/Symantas/chatty/releases/download/v{a}.{b}.{c}/SHA256SUMS");
    let list = crate::download::download_from_github(&url, 64 << 10, std::time::Duration::from_secs(60))
        .map_err(|e| format!("cannot get the list of version {a}.{b}.{c} from GitHub: {e}"))?;
    if lists(&String::from_utf8_lossy(&list), sha256, std::env::consts::OS, std::env::consts::ARCH) {
        Ok(())
    } else {
        Err(format!("version {a}.{b}.{c} on GitHub does not list it"))
    }
}

/// Whether a release's SHA256SUMS has this for its program for that system.
pub(super) fn lists(list: &str, sha256: &str, os: &str, arch: &str) -> bool {
    let name = match os {
        "windows" => format!("chatty-{arch}-pc-windows-msvc/chatty.exe"),
        _ => format!("chatty-{arch}-unknown-linux-musl/chatty"),
    };
    list.lines().filter_map(|line| line.split_once("  ")).any(|(hash, file)| file == name && hash.eq_ignore_ascii_case(sha256))
}

/// `chatty guard lock --undo`
pub(super) fn guard_unlock(yes: bool, store: &KeyStore) -> Result<()> {
    let Some(target) = lockdown::locked() else {
        println!("Chatty is not locked.");
        return Ok(());
    };
    protect_before_administrator(store)?;
    let place = install::Place::here().ok_or_else(|| CliError::Message("this system does not say where your programs go".into()))?;
    refuse_root_in_your_folders(&place)?;
    if Path::new(BOOT_UNIT).exists() || guard::status().loaded() {
        return fail("the kernel guard needs the locked program: run 'chatty guard remove' first");
    }
    if !yes && !confirm("Move Chatty back into your own folder? Malware running as you could then replace it.")? {
        println!("Nothing changed.");
        return Ok(());
    }
    #[cfg(windows)]
    {
        let program = std::fs::read(&target).map_err(|e| CliError::Message(format!("cannot read {}: {e}", target.display())))?;
        place.lead_back(&program, &target).map_err(CliError::Message)?;
        lockdown::remove_as_administrator(&target).map_err(CliError::Message)?;
    }
    #[cfg(not(windows))]
    {
        let sh = Path::new("/bin/sh");
        let command = if is_root() { std::process::Command::new(sh) } else { ask_for_root(sh, "chatty guard lock --undo")? };
        give_back(command, &target, |program| place.lead_back(program, &target).map_err(CliError::Message))?;
    }
    println!("Chatty is in your own folder again: {}", place.program.display());
    Ok(())
}

/// Hands over the program at $1, which only root may read: its size on a line, then the program. Removes it,
/// and its hashes, once it is told that the program arrived.
#[cfg(not(windows))]
pub(super) const GIVE_BACK: &str = r#"set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
wc -c < "$1"
cat "$1"
answer=
read -r answer || :
[ "$answer" = arrived ] || { echo "error: $1 stays: it was not copied" >&2; exit 1; }
rm -f "$1" "$1.sums""#;

/// Have root's `shell` hand over the locked program `target`, `keep` it, and only then have it removed.
#[cfg(not(windows))]
pub(super) fn give_back(mut shell: std::process::Command, target: &Path, keep: impl FnOnce(&[u8]) -> Result<()>) -> Result<()> {
    use std::io::{BufRead, Read};
    use std::process::Stdio;
    let cannot = |why: String| CliError::Message(format!("cannot copy {}: {why}", target.display()));
    let command = shell.args(["-c", GIVE_BACK, "chatty"]).arg(target);
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|e| cannot(e.to_string()))?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else { return Err(cannot("no pipe".into())) };
    let mut output = std::io::BufReader::new(output);
    let mut receive = || -> Result<Vec<u8>> {
        let (mut size, mut program) = (String::new(), Vec::new());
        (&mut output).take(40).read_line(&mut size).map_err(|e| cannot(e.to_string()))?;
        let size = size.trim().parse().ok().filter(|size| (1..=MOST_PROGRAM).contains(size));
        let size = size.ok_or_else(|| cannot("administrator rights were refused, or it is no program".into()))?;
        (&mut output).take(size).read_to_end(&mut program).map_err(|e| cannot(e.to_string()))?;
        if program.len() as u64 != size || !lockdown::holds(target, &program) {
            return Err(cannot("not all of it arrived".into()));
        }
        Ok(program)
    };
    let kept = receive().and_then(|program| keep(&program));
    if kept.is_ok() {
        // An error here means that it ended early, and it says why.
        let _ = input.write_all(b"arrived\n");
    }
    drop(input);
    let status = child.wait().map_err(|e| cannot(e.to_string()))?;
    kept?;
    finished(status)
}

pub(super) fn guard_install(yes: bool, boot: bool, store: &KeyStore) -> Result<()> {
    if let Some(reason) = guard::unsupported_reason() {
        return fail(format!("the kernel guard cannot run here: {reason}"));
    }
    protect_before_administrator(store)?;
    let exe = guard::current_exe().map_err(|e| CliError::Message(e.0))?;
    let movable = lockdown::changeable_by_others(&exe)?.is_some();
    if !yes {
        println!("{GUARD_EXPLANATION}");
        if movable {
            println!("\n{GUARD_COPY_EXPLANATION}");
        }
        if boot {
            println!("\n{GUARD_BOOT_EXPLANATION}");
        }
        println!();
        if !confirm("Load Chatty's kernel guard?")? {
            println!("Nothing changed.");
            return Ok(());
        }
    }
    if !is_root() || movable {
        elevate(&exe, if boot { &["install", "--boot"] } else { &["install"] }, true)?;
        if movable {
            let locked = lockdown::program().unwrap_or_default();
            let moved = install::moved_to(&locked).map_err(CliError::Message)?;
            let how = if moved { "as before, with: chatty".into() } else { format!("with: {}", locked.display()) };
            println!("Chatty is now in {}. Close any Chatty that is open, and start it {how}", locked.display());
        }
        return Ok(());
    }
    load_guard(boot)
}

/// The administrator's part of `guard install`.
fn load_guard(boot: bool) -> Result<()> {
    if let Some(reason) = guard::unsupported_reason() {
        return fail(format!("the kernel guard cannot run here: {reason}"));
    }
    let exe = guard::current_exe().map_err(|e| CliError::Message(e.0))?;
    if lockdown::changeable_by_others(&exe)?.is_some() {
        return fail(format!("{} can be changed by others, so it is not protected", exe.display()));
    }
    // If this fails, the guard still loads: it protects Chatty from the start as well.
    let closed = if lockdown::running_locked() { lockdown::close(&exe) } else { Ok(()) };
    guard::install(Path::new(guard::PIN_DIR)).map_err(|e| CliError::Message(e.0))?;
    println!("Kernel guard: {}", guard::status());
    if boot {
        install_boot_service(&exe)?;
        println!("It loads again at every start-up ({BOOT_UNIT}).");
    }
    println!("Chatty programs started from {} are protected from their first instruction.", exe.display());
    closed.map_err(CliError::Message)
}

pub(super) fn guard_remove(yes: bool, store: &KeyStore) -> Result<()> {
    let installed = Path::new(guard::PIN_DIR).exists() || Path::new(BOOT_UNIT).exists();
    if guard::status() == guard::Status::Off && !installed && is_root() {
        println!("The kernel guard is not loaded.");
        return Ok(());
    }
    protect_before_administrator(store)?;
    if !yes && !confirm("Unload Chatty's kernel guard? Programs with administrator rights could then read Chatty's memory again.")? {
        println!("Nothing changed.");
        return Ok(());
    }
    if !is_root() {
        let exe = guard::current_exe().map_err(|e| CliError::Message(e.0))?;
        return elevate(&exe, &["remove"], false);
    }
    unload_guard()
}

/// The administrator's part of `guard remove`.
fn unload_guard() -> Result<()> {
    let had_service = remove_boot_service()?;
    let removed = guard::remove(Path::new(guard::PIN_DIR)).map_err(|e| CliError::Message(e.0))?;
    println!(
        "{}",
        match (removed, had_service) {
            (true, true) => "Kernel guard unloaded, and its start-up service removed.",
            (true, false) => "Kernel guard unloaded.",
            (false, true) => "Start-up service removed (the guard was not loaded).",
            (false, false) => "The kernel guard was not loaded.",
        }
    );
    if removed {
        println!("A Chatty that is open now stays protected until it closes.");
    }
    Ok(())
}

pub(super) fn is_root() -> bool {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    // SAFETY: geteuid cannot fail.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

/// The program that is running. Its file may hold something else by now: Linux
/// still gives what this process was started from.
pub(super) fn running_program() -> Result<Vec<u8>> {
    let exe = if cfg!(target_os = "linux") { "/proc/self/exe".into() } else { guard::current_exe().map_err(|e| CliError::Message(e.0))? };
    std::fs::read(exe).map_err(|e| CliError::Message(format!("cannot read Chatty's program: {e}")))
}

/// Run the administrator's part `args` of Chatty ([`as_administrator`]). One that others can change is
/// not run: malware running as you could put its own there, and wait for you to
/// type your password. A copy is, which stays as the locked program if `keep`.
pub(super) fn elevate(exe: &Path, args: &[&str], keep: bool) -> Result<()> {
    if lockdown::changeable_by_others(exe)?.is_some() {
        return run_copy_as_root(&running_program()?, args, keep);
    }
    let mut command = ask_for_root(exe, &format!("{} {AS_ADMINISTRATOR} {}", exe.display(), args.join(" ")))?;
    finished(
        command
            .arg(AS_ADMINISTRATOR)
            .args(args)
            .status()
            .map_err(|e| CliError::Message(format!("cannot ask for administrator rights: {e}")))?,
    )
}

/// A command that runs `program` as root. sudo (or pkexec) asks for the
/// password itself: Chatty never sees it. Without them, says to run `instead`.
pub(super) fn ask_for_root(program: &Path, instead: &str) -> Result<std::process::Command> {
    let mut command = if let Some(sudo) = root_tool("sudo", ASKING_TOOLS) {
        let mut c = std::process::Command::new(sudo);
        // -k: always your password, which sudo then does not remember for your other programs.
        c.args(["-k", "--"]);
        c
    } else if let Some(pkexec) = root_tool("pkexec", ASKING_TOOLS) {
        std::process::Command::new(pkexec)
    } else {
        return fail(format!("this needs administrator rights: run '{instead}' as an administrator"));
    };
    command.arg(program);
    println!("This needs administrator rights; your system will ask for your password.");
    Ok(command)
}

/// Where the system's own sudo and pkexec are. Not your PATH: a program of yours can put a folder of its own on it,
/// even one that looks like root's (a file system it made itself says of its files whatever it likes).
pub(super) const ASKING_TOOLS: &str = "/run/wrappers/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// The `tool` in the first of these folders that has it, which only root can change and which runs as root.
/// Others are passed over: they could be there to learn your password.
pub(super) fn root_tool(tool: &str, folders: &str) -> Option<PathBuf> {
    let safe = |file: &Path| matches!(lockdown::changeable_by_others(file), Ok(None));
    std::env::split_paths(folders)
        .map(|folder| folder.join(tool))
        .find(|file| file.is_file() && safe(file) && file.canonicalize().is_ok_and(|real| safe(&real)) && becomes_root(file))
}

/// Whether the system gives a program root's rights: it is root's, says so, and is not on a file system
/// where that does not count, as on all that a user mounted.
#[cfg(unix)]
#[allow(unsafe_code)]
fn becomes_root(file: &Path) -> bool {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let Ok(path) = std::ffi::CString::new(file.as_os_str().as_bytes()) else { return false };
    // SAFETY: a NUL-terminated path in, and a zeroed statvfs (plain integers) for the answer.
    let flags = unsafe {
        let mut info = std::mem::zeroed::<libc::statvfs>();
        if libc::statvfs(path.as_ptr(), &mut info) != 0 {
            return false;
        }
        info.f_flag
    };
    flags & libc::ST_NOSUID == 0 && std::fs::metadata(file).is_ok_and(|info| info.uid() == 0 && info.mode() & 0o4000 != 0)
}

#[cfg(not(unix))]
fn becomes_root(_: &Path) -> bool {
    false
}

pub(super) fn finished(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        fail("not done: administrator rights were refused, or the command failed (see above)")
    }
}

/// Puts the program on its input at $2, owned by root, and runs it with the
/// other arguments; if $2 is empty, runs it and leaves no copy. But only if its
/// SHA-256 is $1, checked on the copy, where nobody but root can change it.
/// Everyone may read it until the program itself changes that (`lockdown::close`), as an older version
/// put here with --allow-older could not start otherwise.
pub(super) const COPY_AND_RUN: &str = r#"set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
hash=$1 to=$2
shift 2
umask 022
mkdir -p /usr/local/bin
new=$(mktemp /usr/local/bin/.chatty.XXXXXX)
trap 'rm -f "$new"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
cat > "$new"
if command -v sha256sum >/dev/null; then sum=$(sha256sum < "$new")
elif command -v shasum >/dev/null; then sum=$(shasum -a 256 < "$new")
elif command -v sha256 >/dev/null; then sum=$(sha256 -q < "$new")
else echo "error: this system has no sha256sum, which checks the copy of Chatty" >&2; exit 1; fi
[ "${sum%% *}" = "$hash" ] || { echo "error: the copy of Chatty is not the program you agreed to: thrown away" >&2; exit 1; }
chown 0:0 "$new"
chmod 755 "$new"
if [ -n "$to" ]; then
    [ ! -d "$to" ] || { echo "error: $to is a folder" >&2; exit 1; }
    mv -f "$new" "$to"
    new=$to
    trap - EXIT INT HUP TERM
fi
"$new" "$@""#;

/// Run `program` with `args` as root, from a copy that only root can change. It
/// stays as the locked program if `keep`. The copy is made of these bytes, not
/// of what is in Chatty's file by then, and until root has checked its SHA-256
/// it runs only the system's own tools.
pub(super) fn run_copy_as_root(program: &[u8], args: &[&str], keep: bool) -> Result<()> {
    let target = lockdown::program().unwrap_or_default();
    // Where others can change the copy too, it is no better than the original.
    let folder = target.ancestors().skip(1).find(|folder| folder.exists()).unwrap_or(Path::new("/"));
    if let Some(path) = lockdown::changeable_by_others(folder)? {
        return fail(format!(
            "{} can be changed by someone other than root, so Chatty is not run as administrator from there. \
             To correct that: sudo chown root:root '{0}' && sudo chmod go-w '{0}'",
            path.display()
        ));
    }
    let cannot = |e: std::io::Error| CliError::Message(format!("cannot copy Chatty: {e}"));
    let hash = hex::encode(crate::crypto::sha256(program));
    let mut command = if is_root() {
        std::process::Command::new("/bin/sh")
    } else {
        ask_for_root(Path::new("/bin/sh"), &format!("chatty {AS_ADMINISTRATOR} {}", args.join(" ")))?
    };
    command.args(["-c", COPY_AND_RUN, "chatty", &hash]).arg(if keep { &*target } else { Path::new("") });
    command.arg(AS_ADMINISTRATOR).args(args);
    let mut child = command.stdin(std::process::Stdio::piped()).spawn().map_err(cannot)?;
    // An error here means that it ended early, and it says why.
    let _ = child.stdin.take().map(|mut input| input.write_all(program));
    finished(child.wait().map_err(cannot)?)
}

pub(super) fn install_boot_service(exe: &Path) -> Result<()> {
    let unit = format!(
        "[Unit]\nDescription=Chatty kernel guard: no other program may debug Chatty or open its memory\n\
         Documentation=https://github.com/Symantas/chatty\nDefaultDependencies=no\nAfter=sys-fs-bpf.mount\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={} {AS_ADMINISTRATOR} install\n\n\
         [Install]\nWantedBy=sysinit.target\n",
        exe.display()
    );
    let write = || -> std::io::Result<()> {
        std::fs::write(BOOT_UNIT, unit)?;
        // Whatever the umask was: who can write to it decides what root runs.
        #[cfg(unix)]
        std::fs::set_permissions(BOOT_UNIT, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        Ok(())
    };
    write().map_err(|e| CliError::Message(format!("cannot write {BOOT_UNIT}: {e}")))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "chatty-guard.service"])
}

pub(super) fn remove_boot_service() -> Result<bool> {
    if !Path::new(BOOT_UNIT).exists() {
        return Ok(false);
    }
    let _ = systemctl(&["disable", "chatty-guard.service"]);
    std::fs::remove_file(BOOT_UNIT).map_err(|e| CliError::Message(format!("cannot remove {BOOT_UNIT}: {e}")))?;
    let _ = systemctl(&["daemon-reload"]);
    Ok(true)
}

/// Where the system's own tools are. Not the PATH, which may be yours even as root.
pub(super) const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";

pub(super) fn systemctl(args: &[&str]) -> Result<()> {
    let program = std::env::split_paths(SYSTEM_PATH).map(|folder| folder.join("systemctl")).find(|file| file.is_file());
    let program = program.ok_or_else(|| CliError::Message("this system has no systemctl".into()))?;
    let status = std::process::Command::new(program)
        .env("PATH", SYSTEM_PATH)
        .args(args)
        .status()
        .map_err(|e| CliError::Message(format!("cannot run systemctl: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        fail(format!("systemctl {} failed", args.join(" ")))
    }
}
