// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty's kernel guard: protection that runs in the kernel (ring 0).
//!
//! The rest of Chatty's memory protection (`hardening`, `integrity`, `locked`)
//! runs inside Chatty, as you, so a program running as administrator (root)
//! can switch it off or just read Chatty's memory anyway. Anti-cheat systems
//! such as Riot Vanguard deal with that by loading a kernel driver, which sits
//! below every program, root included. The kernel guard does the same, with
//! three differences:
//!
//! * It is an **eBPF LSM program**, not a kernel module. The kernel checks
//!   it before it runs (the BPF verifier): it cannot crash the system, loop
//!   forever or touch memory it was not given. A bug in a kernel driver can do
//!   all three. (Kernel modules are also often off: `nomodule`, lockdown, Secure Boot.)
//! * **Nothing happens without your consent.** `chatty guard install` says what
//!   it will do and asks first; it needs administrator rights only once, to
//!   load, and asks for those through `sudo`, so you type your own password.
//!   As administrator it runs only a Chatty that nobody else can change.
//!   It is off again at the next restart, unless you ask for `--boot`, or
//!   with `chatty guard remove`.
//! * It does one thing: it stops other processes from debugging or profiling
//!   Chatty, opening its memory, or halting or limiting its watchdog (see `bpf/chatty_guard.bpf.c`), also those
//!   that got ready before Chatty started: a process that is being debugged or
//!   profiled can't become Chatty. While it is loaded, nobody can profile the
//!   whole computer in a way that copies or follows every program's stack
//!   (`perf record -a -g`), or copies registers; other profiling works. Newer
//!   kernels still show an administrator which addresses are in use, not what
//!   is in them. It does not
//!   scan your files or other programs, and sends nothing anywhere.
//!
//! Once installed, it is hard to switch off while it matters. Its list of
//! programs is frozen, and closed to other BPF programs too, so not even an
//! administrator can strike Chatty off it, and every
//! Chatty that starts while the guard is loaded [holds](hold) it: removing the
//! guard then takes effect only when that Chatty closes and its keys are gone.
//! An administrator who loads kernel code of their own (modules, BPF programs,
//! kernel probes), or was profiling the whole computer before the guard was
//! loaded, is still not stopped.
//!
//! Whoever starts Chatty can put it in a sandbox that answers its system calls
//! (seccomp), also its question whether the guard is on. In one, a "yes" proves
//! nothing, and [`status`] says so (a sandbox built to deceive can hide itself, too).
//!
//! Linux only, on kernels with BPF LSM enabled (`bpf` in
//! /sys/kernel/security/lsm). On Windows the same needs a kernel driver signed
//! by Microsoft, which Chatty does not have; macOS allows no third-party kernel
//! code at all. Those keep the user-mode protections only.

use std::fmt;
use std::path::{Path, PathBuf};

/// Where an installed guard is pinned, so it outlives the command that loaded it.
pub const PIN_DIR: &str = "/sys/fs/bpf/chatty-guard";

/// The prctl option the guard answers (see `bpf/chatty_guard.bpf.c`).
pub const CHATTY_PRCTL: i32 = 0x4348_5459;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CHATTY_QUERY: u64 = 1;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CHATTY_ENROLL: u64 = 2;

/// Whether the kernel guard protects the calling process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Loaded, and this process's executable is protected.
    Protected,
    /// Loaded, but this process was already being debugged or profiled when the
    /// guard came, or in the instant Chatty started.
    Watched,
    /// The answer was that this process is protected, but it runs under a
    /// seccomp filter, which can give that answer in the kernel's place.
    Unconfirmed,
    /// Loaded, but not for this executable (e.g. Chatty was upgraded since):
    /// run `chatty guard install` again.
    NotThisBinary,
    /// Not loaded.
    Off,
    /// This system cannot run it.
    Unsupported,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Protected => "on: no other program, administrator included, can debug Chatty or open its memory",
            Status::Watched => "loaded, but another program was already debugging or profiling this Chatty: close it and open it again",
            Status::Unconfirmed => "cannot tell: Chatty runs in a sandbox (seccomp) that could answer 'on' in the kernel's place",
            Status::NotThisBinary => "loaded, but not for this copy of Chatty (installed since?): run 'chatty guard install' again",
            Status::Off => "off ('chatty guard install' turns it on)",
            Status::Unsupported => "not available on this system",
        })
    }
}

impl Status {
    /// Whether a guard seems to be loaded, for this program or another.
    pub fn loaded(self) -> bool {
        match self {
            Status::Protected | Status::Watched | Status::Unconfirmed | Status::NotThisBinary => true,
            Status::Off | Status::Unsupported => false,
        }
    }
}

#[derive(Debug)]
pub struct GuardError(pub String);

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuardError {}

fn err<T>(message: impl Into<String>) -> Result<T, GuardError> {
    Err(GuardError(message.into()))
}

/// One refusal the guard recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Seconds since boot.
    pub seconds: u64,
    pub attacker_pid: u32,
    /// The attacker's program name, as the kernel knew it.
    pub attacker: String,
    /// 0: the whole computer, Chatty included.
    pub target_pid: u32,
    /// What was refused.
    pub what: &'static str,
}

/// What `chatty guard status` reports to an administrator.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub denied_total: u64,
    pub recent: Vec<Refusal>,
}

/// Ask the kernel whether the guard protects this process. Needs no rights:
/// any process may ask about itself.
pub fn status() -> Status {
    imp::status()
}

/// Whether the guard says that this process was already being debugged or
/// profiled ([`Status::Watched`]). One system call, for the watchdog.
pub(crate) fn watched() -> bool {
    imp::watched()
}

/// Why this system cannot run the guard, or `None` if it can (as far as can
/// be told without administrator rights).
pub fn unsupported_reason() -> Option<String> {
    imp::unsupported_reason()
}

/// Load the guard and pin it under `pin_dir`, protecting the running executable.
/// Needs administrator rights. Replaces a guard already there, and keeps
/// protecting what it protected (an older copy of Chatty that is still running).
pub fn install(pin_dir: &Path) -> Result<(), GuardError> {
    imp::install(pin_dir)
}

/// Unload the guard pinned under `pin_dir`. Returns whether one was there.
pub fn remove(pin_dir: &Path) -> Result<bool, GuardError> {
    imp::remove(pin_dir)
}

/// Keep the installed guard loaded for as long as this process runs, whoever
/// removes it. Returns whether it is held. Needs no rights.
pub fn hold() -> bool {
    imp::hold(Path::new(PIN_DIR))
}

/// Whether this process holds the guard.
pub fn held() -> bool {
    imp::held()
}

/// The refusals a pinned guard recorded. Needs administrator rights.
pub fn report(pin_dir: &Path) -> Result<Report, GuardError> {
    imp::report(pin_dir)
}

/// The executable this process runs, for messages and the boot service.
pub fn current_exe() -> Result<PathBuf, GuardError> {
    std::env::current_exe().map_err(|e| GuardError(format!("cannot find Chatty's own program file: {e}")))
}

#[cfg(target_os = "linux")]
pub use imp::Loaded;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod imp {
    use super::*;
    use aya::maps::{Array, HashMap, Map, MapData};
    use aya::programs::links::{FdLink, PinnedLink};
    use aya::programs::Lsm;
    use aya::{Btf, Ebpf, EbpfLoader};
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    /// What loading says when the kernel refuses LSM programs outright (no verifier log).
    pub const REFUSED: &str = "this kernel, or a sandbox it runs in, refuses LSM programs even to an administrator";

    /// The kernel guard, built from bpf/chatty_guard.bpf.c by bpf/build.sh.
    static OBJECT: &[u8] = aya::include_bytes_aligned!("guard/chatty_guard.bpf.o");

    /// (program name in the object, LSM hook)
    const PROGRAMS: [(&str, &str); 13] = [
        ("chatty_ptrace_access_check", "ptrace_access_check"),
        ("chatty_ptrace_traceme", "ptrace_traceme"),
        ("chatty_bprm_check_security", "bprm_check_security"),
        ("chatty_bprm_committed_creds", "bprm_committed_creds"),
        ("chatty_perf_event_alloc", "perf_event_alloc"),
        ("chatty_perf_event_read", "perf_event_read"),
        ("chatty_perf_event_write", "perf_event_write"),
        ("chatty_capable", "capable"),
        ("chatty_task_alloc", "task_alloc"),
        ("chatty_task_setrlimit", "task_setrlimit"),
        ("chatty_task_setscheduler", "task_setscheduler"),
        ("chatty_task_kill", "task_kill"),
        ("chatty_task_prctl", "task_prctl"),
    ];
    const MAPS: [&str; 4] = ["protected", "enrolled", "config", "events"];
    /// Not pinned: what the guard keeps about single threads.
    const THREAD_MAPS: [&str; 2] = ["opening", "label"];

    /// struct exe_id, struct config and struct event of the BPF program, as words.
    type ExeId = [u64; 2];
    type Config = [u64; 3];
    type Event = [u64; 6];

    /// Ask the guard; its answer is the errno (see the BPF program).
    fn prctl(op: u64) -> i32 {
        // SAFETY: prctl with plain integer arguments; an option the kernel does
        // not know (no guard loaded) fails with EINVAL and changes nothing.
        let rc = unsafe { libc::prctl(CHATTY_PRCTL, op as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
        if rc == 0 {
            0
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        }
    }

    pub fn status() -> Status {
        match prctl(CHATTY_QUERY) {
            libc::EALREADY if seccomp_filtered(fs::read_to_string("/proc/self/status").ok().as_deref()) => Status::Unconfirmed,
            libc::EALREADY => Status::Protected,
            libc::EBUSY => Status::Watched,
            libc::ESTALE => Status::NotThisBinary,
            _ if unsupported_reason().is_some() => Status::Unsupported,
            _ => Status::Off,
        }
    }

    pub fn watched() -> bool {
        prctl(CHATTY_QUERY) == libc::EBUSY
    }

    /// Whether a seccomp filter may answer this process's system calls, from its
    /// /proc/self/status. One that cannot be read counts as a filter; a kernel
    /// without seccomp has no such line. (A sandbox built to deceive can forge
    /// that file too: this exposes the simple ones.) Chatty's own filters answer nothing (see `sandbox`): they
    /// don't count, if there was no other before them.
    pub(super) fn seccomp_filtered(status: Option<&str>) -> bool {
        let Some(status) = status else { return true };
        let filtered = status.lines().find_map(|l| l.strip_prefix("Seccomp:")).is_some_and(|mode| mode.trim() != "0");
        filtered && !crate::sandbox::only_our_filters(status)
    }

    pub fn unsupported_reason() -> Option<String> {
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            return Some("this kernel has no BTF type information (CONFIG_DEBUG_INFO_BTF), which the guard needs".into());
        }
        match fs::read_to_string("/sys/kernel/security/lsm") {
            Ok(lsms) if !lsms.trim().split(',').any(|l| l == "bpf") => Some(format!(
                "BPF LSM is not enabled in this kernel (active: {}). Add 'bpf' to the lsm= kernel parameter, e.g. lsm={},bpf, and restart",
                lsms.trim(),
                lsms.trim()
            )),
            _ => None, // on, or securityfs is not readable here: loading will tell
        }
    }

    fn is_root() -> bool {
        // SAFETY: geteuid has no arguments and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    /// The guard loaded and attached by this process. Dropping it unloads it,
    /// unless it was pinned.
    pub struct Loaded {
        bpf: Ebpf,
        links: Vec<(&'static str, FdLink)>,
    }

    impl Loaded {
        /// Load and attach the guard. It protects nothing until something is enrolled.
        pub fn load() -> Result<Loaded, GuardError> {
            Loaded::load_without(None)
        }

        /// As `load`, but leave one hook out: tests see what the others do without it.
        pub(super) fn load_without(left_out: Option<&str>) -> Result<Loaded, GuardError> {
            if let Some(reason) = unsupported_reason() {
                return err(reason);
            }
            if !is_root() {
                return err("loading the kernel guard needs administrator rights");
            }
            let btf = Btf::from_sys_fs().map_err(|e| GuardError(format!("cannot read the kernel's BTF: {e}")))?;
            let mut bpf = EbpfLoader::new()
                .btf(Some(&btf))
                .allow_unsupported_maps() // task storage (THREAD_MAPS), which aya has no type for
                .load(OBJECT)
                .map_err(|e| GuardError(format!("the kernel refused the guard's maps: {e}")))?;
            let mut links = Vec::new();
            for (name, hook) in PROGRAMS {
                if left_out == Some(hook) {
                    continue;
                }
                let program: &mut Lsm = bpf
                    .program_mut(name)
                    .ok_or_else(|| GuardError(format!("the guard has no program {name}")))?
                    .try_into()
                    .map_err(|e| GuardError(format!("{name}: {e}")))?;
                program.load(hook, &btf).map_err(|e| {
                    if format!("{e:?}").contains("PermissionDenied") {
                        GuardError(format!("{REFUSED} ({hook}: {e})"))
                    } else {
                        GuardError(format!("the kernel refused the guard ({hook}): {e}"))
                    }
                })?;
                let id = program.attach().map_err(|e| GuardError(format!("cannot attach the guard to {hook}: {e}")))?;
                let link = program.take_link(id).map_err(|e| GuardError(format!("{hook}: {e}")))?;
                links.push((hook, FdLink::from(link)));
            }
            Ok(Loaded { bpf, links })
        }

        fn map(&mut self, name: &str) -> &mut Map {
            self.bpf.map_mut(name).expect("the guard's maps are in the object")
        }

        /// Protect the executable this process runs.
        pub fn enroll_self(&mut self) -> Result<(), GuardError> {
            ask_to_enroll(Array::try_from(self.map("config")).map_err(map_error)?)?;
            let enrolled: Array<_, ExeId> = Array::try_from(self.map("enrolled")).map_err(map_error)?;
            let id = enrolled.get(&0, 0).map_err(map_error)?;
            self.protect(&[id])
        }

        /// Protect the executables `ids`.
        fn protect(&mut self, ids: &[ExeId]) -> Result<(), GuardError> {
            let mut protected: HashMap<_, ExeId, u32> = HashMap::try_from(self.map("protected")).map_err(map_error)?;
            for id in ids {
                protected.insert(id, 1, 0).map_err(map_error)?;
            }
            Ok(())
        }

        /// From now on, no system call changes the guard's maps, root's included.
        /// (No BPF program could ever change the list of protected programs:
        /// BPF_F_RDONLY_PROG.)
        fn freeze(&mut self) -> Result<(), GuardError> {
            use std::os::fd::{AsFd, AsRawFd};
            const BPF_MAP_FREEZE: libc::c_int = 22;
            for name in MAPS.into_iter().chain(THREAD_MAPS) {
                let fd = match self.map(name) {
                    // (Unsupported: by aya, which has no name for task storage.)
                    Map::Array(data) | Map::HashMap(data) | Map::Unsupported(data) => data.fd().as_fd().as_raw_fd(),
                    _ => return err(format!("the guard's {name} map is not what was built")),
                };
                bpf(BPF_MAP_FREEZE, &(fd as u32)).map_err(|e| GuardError(format!("cannot freeze the guard's {name} map: {e}")))?;
            }
            Ok(())
        }

        /// Keep the guard loaded after this process exits.
        pub fn pin(mut self, dir: &Path) -> Result<(), GuardError> {
            fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| GuardError(format!("cannot create {}: {e}", dir.display())))?;
            for name in MAPS {
                self.map(name).pin(dir.join(name)).map_err(|e| GuardError(format!("cannot pin the guard's {name} map: {e}")))?;
            }
            for (hook, link) in self.links.drain(..) {
                link.pin(dir.join(hook)).map_err(|e| GuardError(format!("cannot pin the guard on {hook}: {e}")))?;
            }
            Ok(())
        }
    }

    /// The bpf(2) system call for the two commands aya does not offer.
    fn bpf<T>(command: libc::c_int, attributes: &T) -> std::io::Result<libc::c_int> {
        // SAFETY: the kernel reads `size_of::<T>()` bytes of plain data that outlives the call.
        let rc = unsafe { libc::syscall(libc::SYS_bpf, command, attributes as *const T, std::mem::size_of::<T>()) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as libc::c_int)
        }
    }

    /// Where any user can reach the guard's attachments, to hold them:
    /// /sys/fs/bpf itself is usually closed to all but root.
    fn hold_dir(pin_dir: &Path) -> PathBuf {
        Path::new("/run").join(pin_dir.file_name().unwrap_or_default())
    }

    fn c_path(path: &Path) -> std::ffi::CString {
        std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap_or_default()
    }

    /// Show the attachments in `hold_dir`. An open one keeps the guard loaded
    /// and allows nothing else: LSM attachments cannot be changed or detached.
    fn offer_to_hold(pin_dir: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for (_, hook) in PROGRAMS {
            fs::set_permissions(pin_dir.join(hook), fs::Permissions::from_mode(0o666))?;
        }
        fs::set_permissions(pin_dir, fs::Permissions::from_mode(0o755))?;
        let to = hold_dir(pin_dir);
        fs::create_dir_all(&to)?;
        let (from, to) = (c_path(pin_dir), c_path(&to));
        // SAFETY: a bind mount between two NUL-terminated paths.
        if unsafe { libc::mount(from.as_ptr(), to.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    static HELD: std::sync::OnceLock<Vec<std::os::fd::OwnedFd>> = std::sync::OnceLock::new();

    pub fn hold(pin_dir: &Path) -> bool {
        use std::os::fd::FromRawFd;
        const BPF_OBJ_GET: libc::c_int = 7;
        #[repr(C)]
        struct Attributes {
            path: u64,
            fd: u32,
            flags: u32,
        }
        HELD.get_or_init(|| {
            let mut held = Vec::new();
            for (_, hook) in PROGRAMS {
                let path = c_path(&hold_dir(pin_dir).join(hook));
                let Ok(fd) = bpf(BPF_OBJ_GET, &Attributes { path: path.as_ptr() as u64, fd: 0, flags: 0 }) else { return Vec::new() };
                // SAFETY: a new file descriptor that nothing else owns (close-on-exec, as all bpf ones).
                held.push(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
            }
            held
        });
        held()
    }

    pub fn held() -> bool {
        HELD.get().is_some_and(|held| !held.is_empty())
    }

    fn map_error(e: aya::maps::MapError) -> GuardError {
        GuardError(format!("the guard's map: {e}"))
    }

    /// Open the enrolment window for this process only, have the guard note its
    /// executable in the `enrolled` map, close the window.
    fn ask_to_enroll<T: std::borrow::BorrowMut<MapData>>(mut config: Array<T, Config>) -> Result<(), GuardError> {
        let mut value = config.get(&0, 0).map_err(map_error)?;
        value[0] = std::process::id() as u64;
        config.set(0, value, 0).map_err(map_error)?;
        let enrolled = prctl(CHATTY_ENROLL);
        let mut value = config.get(&0, 0).map_err(map_error)?;
        value[0] = 0;
        config.set(0, value, 0).map_err(map_error)?;
        match enrolled {
            libc::EALREADY => Ok(()),
            errno => err(format!("the guard refused to protect this program (error {errno})")),
        }
    }

    fn pinned_map(dir: &Path, name: &str) -> Result<Map, GuardError> {
        let data = MapData::from_pin(dir.join(name)).map_err(|e| GuardError(format!("cannot open the guard's {name} map: {e}")))?;
        Map::from_map_data(data).map_err(map_error)
    }

    /// bpffs must be mounted at /sys/fs/bpf to pin; systemd does it at boot, containers often do not.
    fn ensure_bpffs(dir: &Path) -> Result<(), GuardError> {
        const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
        let root = dir.parent().unwrap_or(dir);
        let path = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).map_err(|_| GuardError("bad pin path".into()))?;
        // SAFETY: statfs is plain old data; all zeros is a valid value.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: statfs writes into the struct we own; path is NUL-terminated.
        if unsafe { libc::statfs(path.as_ptr(), &mut fs) } == 0 && fs.f_type as i64 == BPF_FS_MAGIC {
            return Ok(());
        }
        fs::create_dir_all(root).map_err(|e| GuardError(format!("cannot create {}: {e}", root.display())))?;
        let source = c"bpf";
        // As systemd mounts it: without this, anyone may write there.
        let options = c"mode=0700";
        // SAFETY: mount with NUL-terminated strings, also for the options.
        if unsafe { libc::mount(source.as_ptr(), path.as_ptr(), source.as_ptr(), 0, options.as_ptr().cast()) } != 0 {
            return err(format!("cannot mount the BPF filesystem on {}: {}", root.display(), std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Whether the guard's folder is there. Refuses one that is not root's own:
    /// where others may write to bpffs, they can make it first.
    pub(super) fn pinned(dir: &Path) -> Result<bool, GuardError> {
        let about = match fs::symlink_metadata(dir) {
            Ok(about) => about,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return err(format!("cannot look at {}: {e}", dir.display())),
        };
        if !about.is_dir() || about.uid() != 0 || about.mode() & 0o022 != 0 {
            return err(format!("{} was not made by an administrator: delete it (as administrator) and try again", dir.display()));
        }
        Ok(true)
    }

    pub fn install(dir: &Path) -> Result<(), GuardError> {
        let mut loaded = Loaded::load()?;
        ensure_bpffs(dir)?;
        // Keep protecting what an earlier guard protected, e.g. a Chatty
        // started before an upgrade, which runs the old file.
        let mut earlier = Vec::new();
        if pinned(dir)? && dir.join("protected").exists() {
            if let Ok(map) = pinned_map(dir, "protected") {
                if let Ok(old) = HashMap::<_, ExeId, u32>::try_from(map) {
                    earlier.extend(old.keys().filter_map(Result::ok));
                }
            }
        }
        // The map holds 16. A stale entry costs a slot, and protects whatever
        // file has since been given the old one's inode number.
        earlier.truncate(12);
        loaded.protect(&earlier)?;
        loaded.enroll_self()?;
        loaded.freeze()?;
        // The new guard is attached alongside the old, and pinned next to it
        // before the old one's pins go: at no point is there no guard, whatever fails.
        let new = new_dir(dir);
        unpin(&new)?;
        if let Err(e) = loaded.pin(&new) {
            let _ = unpin(&new);
            return Err(e);
        }
        unpin(dir)?;
        fs::rename(&new, dir).map_err(|e| GuardError(format!("cannot rename {}: {e}", new.display())))?;
        // Where this fails (some containers) the guard works all the same; it can only be removed at any time.
        let _ = offer_to_hold(dir);
        Ok(())
    }

    /// Where `install` pins the new guard until it has replaced the old one.
    pub(super) fn new_dir(dir: &Path) -> PathBuf {
        let mut name = dir.file_name().unwrap_or_default().to_owned();
        name.push("-new"); // (bpffs allows no dots)
        dir.with_file_name(name)
    }

    pub fn remove(dir: &Path) -> Result<bool, GuardError> {
        let new = new_dir(dir); // there only if an install was cut short
        if !dir.exists() && !new.exists() {
            return Ok(false);
        }
        if !is_root() {
            return err("removing the kernel guard needs administrator rights");
        }
        let (old, new) = (unpin(dir), unpin(&new));
        Ok(old? | new?)
    }

    /// Take down the pins in `dir`, as many as can be, and report the first failure.
    fn unpin(dir: &Path) -> Result<bool, GuardError> {
        // First, and even if the pins are gone: nothing new can be mounted over a folder that is gone.
        let to = hold_dir(dir);
        // SAFETY: unmounts what offer_to_hold mounted, by its NUL-terminated path; nothing there is fine.
        unsafe { libc::umount2(c_path(&to).as_ptr(), libc::MNT_DETACH) };
        let _ = fs::remove_dir(&to);
        if !pinned(dir)? {
            return Ok(false);
        }
        let mut done = Ok(false);
        let mut note = |result: Result<(), GuardError>| match result {
            Ok(()) => done = std::mem::replace(&mut done, Ok(true)).map(|_| true),
            Err(e) if done.is_ok() => done = Err(e),
            Err(_) => {}
        };
        // The hook that says "protected" is the last in the list. It goes first: it must not outlive the others.
        for (_, hook) in PROGRAMS.iter().rev() {
            let path = dir.join(hook);
            if path.exists() {
                let link = PinnedLink::from_pin(&path).map_err(|e| GuardError(format!("cannot open the guard on {hook}: {e}")));
                note(link.and_then(|l| l.unpin().map(drop).map_err(|e| GuardError(format!("cannot unpin the guard on {hook}: {e}")))));
            }
        }
        for name in MAPS {
            let path = dir.join(name);
            if path.exists() {
                note(fs::remove_file(&path).map_err(|e| GuardError(format!("cannot remove {}: {e}", path.display()))));
            }
        }
        let _ = fs::remove_dir(dir);
        done
    }

    pub fn report(dir: &Path) -> Result<Report, GuardError> {
        if !is_root() {
            return err("the guard's record of refusals needs administrator rights");
        }
        pinned(dir)?;
        let config: Array<_, Config> = Array::try_from(pinned_map(dir, "config")?).map_err(map_error)?;
        let events: Array<_, Event> = Array::try_from(pinned_map(dir, "events")?).map_err(map_error)?;
        let config = config.get(&0, 0).map_err(map_error)?;
        let (cursor, denied) = (config[1], config[2]);
        let slots = events.len() as u64;
        let mut recent = Vec::new();
        for n in cursor.saturating_sub(slots)..cursor {
            let event = events.get(&((n % slots) as u32), 0).map_err(map_error)?;
            recent.push(decode(&event));
        }
        Ok(Report { denied_total: denied, recent })
    }

    fn decode(event: &Event) -> Refusal {
        let comm: Vec<u8> = event[4].to_ne_bytes().into_iter().chain(event[5].to_ne_bytes()).take_while(|&b| b != 0).collect();
        let (kind, mode) = (event[3] as u32, (event[3] >> 32) as u32);
        let what = match kind {
            2 => "ask to be traced (PTRACE_TRACEME)",
            3 => "start under a debugger or profiler",
            4 => "profile (perf)",
            5 => "copy or follow every program's stack or registers (perf)",
            6 => "change its limits (prlimit)",
            7 => "change when or where it runs (sched_setscheduler, sched_setaffinity)",
            8 => "halt it (SIGSTOP and the like)",
            _ if mode & 0x02 != 0 => "debug or read/write memory (ptrace attach, /proc/<pid>/mem, process_vm_readv/writev)",
            _ => "inspect (/proc/<pid>/maps, environ, ...)",
        };
        Refusal {
            seconds: event[0] / 1_000_000_000,
            attacker_pid: event[1] as u32,
            attacker: String::from_utf8_lossy(&comm).into_owned(),
            target_pid: event[2] as u32,
            what,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn status() -> Status {
        Status::Unsupported
    }

    pub fn watched() -> bool {
        false
    }

    pub fn unsupported_reason() -> Option<String> {
        Some(if cfg!(windows) {
            "on Windows, kernel protection needs a driver signed by Microsoft, which Chatty does not have. Chatty's own protections are on anyway: see 'chatty guard status'".into()
        } else if cfg!(target_os = "macos") {
            "macOS allows no third-party kernel code. Chatty's own protections are on anyway: see 'chatty guard status'".into()
        } else {
            "the kernel guard is for Linux only".into()
        })
    }

    pub fn install(_: &Path) -> Result<(), GuardError> {
        err(unsupported_reason().unwrap_or_default())
    }

    pub fn remove(_: &Path) -> Result<bool, GuardError> {
        Ok(false)
    }

    pub fn hold(_: &Path) -> bool {
        false
    }

    pub fn held() -> bool {
        false
    }

    pub fn report(_: &Path) -> Result<Report, GuardError> {
        err(unsupported_reason().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests;
