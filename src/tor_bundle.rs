// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A Tor of Chatty's own, for those who have none.
//!
//! Connecting without a relay needs the `tor` program. Where there is none,
//! Chatty gets the Tor Project's own build (the Tor Expert Bundle, made for
//! programs like this one) from torproject.org, once you allow it. The exact
//! file is pinned here by its SHA-256: anything else is refused, whoever sent
//! it. It is kept with Chatty's other data, for you only, and nothing on the
//! system is changed.
//!
//! Only this first download goes straight to torproject.org, which whoever watches
//! your network can see. A newer one, or one in place of a damaged one, comes
//! through the Tor that is there, and never another way without asking.
//!
//! Each of its files is pinned too, and checked every time before Tor starts:
//! a changed, missing or added file (a library planted next to `tor` would be
//! loaded by it) means that it is not run. This Tor comes before one installed
//! on the system; any other has to be a version that is still safe to use
//! ([`OLDEST`]).
//!
//! A new version of Tor comes with a new version of Chatty: change `VERSION`,
//! `BUNDLES` and the lists of files together, from the
//! `sha256sums-signed-build.txt` next to the bundles, after checking its
//! signature (the files' own sums: `sha256sum` in the bundle's `tor` folder).
//! Keep the files of the version before in `EARLIER`, so that it can still fetch the new one.
//! Raise `OLDEST` when a release of Tor fixes what could expose its users.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::crypto::sha256;
use crate::download::{download, Route};
use crate::install;
#[cfg(target_os = "linux")]
use crate::sealed::{Cannot, Sealed};
use crate::tor::WayOut;

/// The Tor Browser release the bundle belongs to.
pub const VERSION: &str = "16.0.4";

/// A file of a bundle: its path in the bundle's `tor` folder, and its SHA-256.
type File = (&'static str, &'static str);

/// The bundle for one kind of system.
struct Bundle {
    os: &'static str,
    arch: &'static str,
    /// The system's name in the file's name.
    name: &'static str,
    /// The archive's SHA-256.
    hash: &'static str,
    /// Every file in its `tor` folder, and nothing else may be there.
    files: &'static [File],
}

const BUNDLES: &[Bundle] = &[
    Bundle {
        os: "windows",
        arch: "x86_64",
        name: "windows-x86_64",
        hash: "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9",
        files: WINDOWS_X86_64,
    },
    Bundle {
        os: "linux",
        arch: "x86_64",
        name: "linux-x86_64",
        hash: "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7",
        files: LINUX_X86_64,
    },
    Bundle {
        os: "linux",
        arch: "aarch64",
        name: "linux-aarch64",
        hash: "e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98",
        files: LINUX_AARCH64,
    },
];

const WINDOWS_X86_64: &[File] = &[
    ("pluggable_transports/README.CONJURE.md", "f7e9211dd0e0089c93a0a84329fed41b2ac7b988531475b5eb2c86d38ad64d6c"),
    ("pluggable_transports/conjure-client.exe", "220513bdb22326ca599529f40251b90174feb22bc51cdf7fe781ec1ae5945841"),
    ("pluggable_transports/lyrebird.exe", "a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c"),
    ("pluggable_transports/pt_config.json", "3f11d303c30191b3b1d382b9badd882d87fd87550d061f7d25a1b31226fc9b75"),
    ("tor-gencert.exe", "e3660a89d41c9edd39c0c6137cfbe4db636063e95d1877df747e6070bd4e6b7c"),
    ("tor.exe", "67a4e82af0ff88e04d0cda06d185ce9f140001f182d485295f6e0442925abf43"),
];

const LINUX_X86_64: &[File] = &[
    ("libcrypto.so.3", "5aeabfdc44a25644ba8aa1fca1195eb8d1ee5620dd997071de96e1e7c8e60323"),
    ("libevent-2.1.so.7", "d252ad9c63de5ac276bdcf73f466ecf6ce0b390f33c3d241b6a32ea4e2f59ef6"),
    ("libssl.so.3", "174da9f11040f8458da324dd9f12bd5580ac74106300b3fb37ac40ac429c3bcb"),
    ("pluggable_transports/README.CONJURE.md", "f7e9211dd0e0089c93a0a84329fed41b2ac7b988531475b5eb2c86d38ad64d6c"),
    ("pluggable_transports/conjure-client", "5aa1abe65b8d52089e3a4a5c178e851059f7f3f5db2b84f271987e00ed241209"),
    ("pluggable_transports/lyrebird", "129e6ed4b4a825b62bf9e3874743636b471440f2a161a5f453ae4045a6d1d711"),
    ("pluggable_transports/pt_config.json", "2f7cf039710e96b70ea7d45473b905f9a6ce9a8b65e9f03e2507135ae8c75407"),
    ("tor", "b552fc01a8d81f131b5f73cf3bbc88531fccc0af733ff5f18f309db7f688b742"),
];

const LINUX_AARCH64: &[File] = &[
    ("libcrypto.so.3", "fcd2e9e3b000c49599b9b4d6aa8a560ca6850b97facbefe7292a93614f6db40d"),
    ("libevent-2.1.so.7", "097958f586ffce01273a57557e17062357d92343724e1f112ea61ad8261ce577"),
    ("libssl.so.3", "fa774fca7fbc066015a34844dfd81229653b6a1005c2ca5164025dccd460bc89"),
    ("pluggable_transports/README.CONJURE.md", "f7e9211dd0e0089c93a0a84329fed41b2ac7b988531475b5eb2c86d38ad64d6c"),
    ("pluggable_transports/conjure-client", "3aa7436e8f8ecaad8d8b3e323ec5a8ac1399f8ced3087512351dc312727758bd"),
    ("pluggable_transports/lyrebird", "2063a49c4d5013c19b9d8a4a83fdc2fb4804e9178a347d0172d303d10242d012"),
    ("pluggable_transports/pt_config.json", "2f7cf039710e96b70ea7d45473b905f9a6ce9a8b65e9f03e2507135ae8c75407"),
    ("tor", "1b7adac3be2d6427afe1b7fdbb52601495ebf6e13383c73921ed9d878c94c139"),
];

/// The bundle of an earlier Chatty: its version, its system, and its files. It is run
/// for one thing only: to fetch the new one through ([`get`]).
struct Earlier {
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    files: &'static [File],
}

/// None yet: every Chatty so far came with the same Tor. Leave one out if running it at all is a danger.
const EARLIER: &[Earlier] = &[];

/// The oldest version of Tor that Chatty runs. Tor 0.4.8 and older get no more
/// fixes, and the network has stopped serving them; 0.4.9.13 and 0.4.9.14 fixed
/// how connections are kept apart, and which computers onion services go through.
const OLDEST: [u32; 4] = [0, 4, 9, 14];
/// How long `tor --version` may take.
const VERSION_TIME: Duration = Duration::from_secs(10);

/// Where the files are: the second keeps the older ones too.
const SITES: [&str; 2] = ["https://dist.torproject.org/torbrowser", "https://archive.torproject.org/tor-package-archive/torbrowser"];
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Twice what the largest bundle takes now.
const MAX_SIZE: usize = 80 << 20;
const TIME: Duration = Duration::from_secs(600);

/// The `tor` to run, and the folder of its own libraries, if it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub path: OsString,
    pub libraries: Option<PathBuf>,
    /// The program that disguises connections to bridges (lyrebird), if there is one.
    pub transports: Option<PathBuf>,
    /// One from a bundle that Chatty got, with every file checked just now. Never by where it is: any
    /// program of yours can put another there.
    pub own: bool,
}

/// All that Chatty's own Tor gets of Chatty's variables: what it needs to run, and nothing that has it load code.
const KEPT: [&str; 14] = [
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "TZ",
    "LANG",
    "LC_ALL",
    "NUMBER_OF_PROCESSORS",
];

impl Program {
    /// A command that runs this Tor, with nothing around it that would have it load other code.
    pub fn command(&self) -> Command {
        self.command_for(&self.path)
    }

    /// The same for `path`: a copy of it, or another program that comes with it.
    pub(crate) fn command_for(&self, path: &std::ffi::OsStr) -> Command {
        let mut command = Command::new(path);
        if self.own {
            command.env_clear();
            command.envs(KEPT.iter().filter_map(|name| Some((name, std::env::var_os(name)?))));
        }
        for (name, _) in std::env::vars_os() {
            // (LD_LIBRARY_PATH too: Chatty asks about it, but Tor would load from there as well)
            if name.to_str().is_none_or(|name| ["LD_", "DYLD_", "GLIBC_TUNABLES", "TOR_PT_"].iter().any(|start| name.starts_with(start))) {
                command.env_remove(name);
            }
        }
        // OpenSSL's settings can name code to load, too.
        const OPENSSL: [&str; 3] = ["OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"];
        match &self.libraries {
            // A Tor from a bundle looks for these in its own, checked folder
            // only. (There are none in it.)
            Some(libraries) => {
                for (name, file) in OPENSSL.into_iter().zip(["no-openssl.cnf", "no-modules", "no-engines"]) {
                    command.env(name, libraries.join(file));
                }
                if cfg!(all(unix, not(target_os = "macos"))) {
                    command.env("LD_LIBRARY_PATH", libraries);
                }
            }
            None => OPENSSL.iter().for_each(|name| {
                command.env_remove(name);
            }),
        }
        #[cfg(unix)]
        {
            // Ctrl-C in the terminal is for Chatty, which ends Tor itself.
            std::os::unix::process::CommandExt::process_group(&mut command, 0);
        }
        #[cfg(windows)]
        {
            std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
        }
        command
    }
}

/// A program to be run from a copy in memory that nobody can read or change ([`crate::sealed`]).
#[cfg(target_os = "linux")]
pub struct Copy {
    pub command: Command,
    /// The copies: they have to be there until it was started.
    _files: Vec<Sealed>,
}

#[cfg(target_os = "linux")]
impl Program {
    /// This Tor and its own libraries. Of Chatty's own Tor, what is copied is checked once more:
    /// another program may have changed the files since they were found.
    pub fn sealed(&self) -> Result<Copy, Cannot> {
        let tor = Sealed::program("tor", &self.read(Path::new(&self.path), "tor")?)?;
        let mut command = self.command_for(tor.path().as_os_str());
        std::os::unix::process::CommandExt::arg0(&mut command, "tor");
        let mut files = vec![tor];
        if let Some(folder) = &self.libraries {
            // (another Tor than Chatty's own may bring only some of them)
            for name in LIBRARIES.into_iter().filter(|name| self.own || folder.join(name).is_file()) {
                files.push(Sealed::library(name, &self.read(&folder.join(name), name)?)?);
            }
            // By their names inside, these are the libraries that Tor asks for: no others are looked for.
            let paths: Vec<String> = files[1..].iter().map(|file| file.path().display().to_string()).collect();
            command.env("LD_PRELOAD", paths.join(":"));
            if self.own {
                command.env_remove("LD_LIBRARY_PATH");
            }
        }
        Ok(Copy { command, _files: files })
    }

    /// The program that disguises connections to bridges, if there is one.
    pub fn sealed_transports(&self) -> Option<Result<Copy, Cannot>> {
        let path = self.transports.as_ref()?;
        let copy = || {
            let lyrebird = Sealed::program("lyrebird", &self.read(path, &format!("{TRANSPORTS}/lyrebird"))?)?;
            let mut command = self.command_for(lyrebird.path().as_os_str());
            command.env_remove("LD_LIBRARY_PATH");
            std::os::unix::process::CommandExt::arg0(&mut command, "lyrebird");
            Ok(Copy { command, _files: vec![lyrebird] })
        };
        Some(copy())
    }

    /// The file at `path`: if this is Chatty's own Tor, only as it is pinned for `name`.
    fn read(&self, path: &Path, name: &str) -> Result<Vec<u8>, Cannot> {
        let bytes = std::fs::read(path).map_err(|e| Cannot::Now(format!("cannot read {}: {e}", path.display())))?;
        if self.own && !pinned(name, &hex::encode(sha256(&bytes))) {
            return Err(Cannot::Now(format!("{name} of Chatty's own Tor was changed just now")));
        }
        Ok(bytes)
    }
}

/// The libraries that come with a bundle's Tor, those that others need first.
#[cfg(target_os = "linux")]
const LIBRARIES: [&str; 3] = ["libcrypto.so.3", "libssl.so.3", "libevent-2.1.so.7"];

/// Whether a file with this hash is `name` in a bundle for this computer.
#[cfg(target_os = "linux")]
fn pinned(name: &str, hash: &str) -> bool {
    let here = (std::env::consts::OS, std::env::consts::ARCH);
    let earlier = EARLIER.iter().filter(|e| (e.os, e.arch) == here).map(|e| e.files);
    bundle().map(|b| b.files).into_iter().chain(earlier).flatten().any(|file| *file == (name, hash))
}

const MISSING: &str = "Tor is not installed: 'chatty direct on' in a terminal can get it for you. Or install it (the 'tor' \
     package on Linux; on Windows, the Tor Expert Bundle), or set CHATTY_TOR to the tor program";
/// How to get another Tor when the one there is cannot be used.
fn get_another() -> &'static str {
    if bundle().is_none() {
        return "Install a newer 'tor' package, or set CHATTY_TOR to a newer tor program";
    }
    "To have Chatty get its own from torproject.org: 'chatty direct on'. Your address stays the same"
}

/// The Tor to run, checked; see [`locate`]. None: there is none that can be
/// used, or it lacks what your bridges need, and Chatty's own has it.
pub fn find() -> Option<Program> {
    locate().ok().filter(|tor| tor.transports.is_some() || bundle().is_none() || !crate::bridges::need_disguise())
}

/// The Tor to run: `CHATTY_TOR` if you set it, else Chatty's own, else the one on your PATH.
///
/// Chatty's own has exactly the files this Chatty knows. If one was changed,
/// that is an error, and no other Tor is run in its place. The others say which
/// version they are, and an old one is refused.
pub fn locate() -> Result<Program, String> {
    let program = choose()?;
    let own = program.own;
    uses(Used { path: program.path.clone().into(), own });
    Ok(program)
}

/// The Tor that was found last.
#[derive(Clone, Debug)]
pub struct Used {
    pub path: PathBuf,
    /// Chatty's own, whose files it knows.
    pub own: bool,
}

static USED: Mutex<Option<Used>> = Mutex::new(None);

pub(crate) fn uses(tor: Used) {
    *USED.lock().unwrap_or_else(|e| e.into_inner()) = Some(tor);
}

pub fn used() -> Option<Used> {
    USED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What you should know about that Tor: that it is not Chatty's own.
pub fn note() -> Option<String> {
    let tor = used().filter(|tor| !tor.own)?;
    let path = tor.path.display();
    Some(if std::env::var_os("CHATTY_TOR").is_some() {
        format!("the variable CHATTY_TOR has Chatty use another Tor than its own: {path}. It learns who your friends are. If you did not set that, unset it")
    } else {
        format!("Chatty has no Tor of its own here, so it uses the one on your PATH: {path}. It learns who your friends are")
    })
}

/// Your signed store says that Chatty has its own Tor here.
static OWN_EXPECTED: AtomicBool = AtomicBool::new(false);

pub fn expect_own(own: bool) {
    OWN_EXPECTED.store(own, Ordering::SeqCst);
}

fn choose() -> Result<Program, String> {
    if let Some(chosen) = std::env::var_os("CHATTY_TOR") {
        // Its full path: Tor may be started in another folder.
        let chosen = Path::new(&chosen);
        let path = if chosen.components().count() > 1 {
            std::path::absolute(chosen).map_err(|e| format!("CHATTY_TOR: {e}"))?
        } else {
            on_path(chosen).or_else(|| on_path(&chosen.with_extension(std::env::consts::EXE_EXTENSION))).ok_or(MISSING)?
        };
        let folder = path.parent().unwrap_or(Path::new("/"));
        // (one from an unpacked bundle needs the libraries next to it)
        let libraries = folder.join("libevent-2.1.so.7").is_file().then(|| folder.to_owned());
        let transports = lyrebird(&folder.join(TRANSPORTS)).or_else(lyrebird_on_path);
        let program = Program { path: path.into_os_string(), libraries, transports, own: false };
        return recent(program).map_err(|why| if why == MISSING { why } else { format!("{why} (CHATTY_TOR names it)") });
    }
    let mut old = None;
    if let (Some(home), Some(bundle)) = (home(), bundle()) {
        if home.join(VERSION).exists() {
            return own(&home, bundle.files);
        }
        old = holds_one(&home).then(|| own(&home, bundle.files).err()).flatten();
    }
    if OWN_EXPECTED.load(Ordering::SeqCst) {
        // (`old`: it is there, but not as it should be)
        return Err(old.unwrap_or_else(|| {
            let place = home().map(|home| home.display().to_string()).unwrap_or_default();
            format!("Chatty's own Tor is gone from {place}, and Chatty does not use another in its place unseen. {}", get_another())
        }));
    }
    let Some(found) = installed() else { return Err(old.unwrap_or(MISSING.into())) };
    recent(found).map_err(|why| format!("{why}. {}", get_another()))
}

/// The folders of your PATH. (One that is not a full path would depend on where Chatty was started.)
fn folders() -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).filter(|folder| folder.is_absolute()).collect()
}

fn on_path(name: &Path) -> Option<PathBuf> {
    folders().iter().map(|folder| folder.join(name)).find(|p| p.is_file())
}

fn lyrebird_on_path() -> Option<PathBuf> {
    folders().iter().find_map(|folder| lyrebird(folder))
}

/// The Tor installed on this computer, not checked yet.
fn installed() -> Option<Program> {
    let path = on_path(Path::new(&format!("tor{}", std::env::consts::EXE_SUFFIX)))?;
    Some(Program { path: path.into_os_string(), libraries: None, transports: lyrebird_on_path(), own: false })
}

/// The folder of the programs for bridges, next to `tor` in a bundle.
const TRANSPORTS: &str = "pluggable_transports";

fn lyrebird(folder: &Path) -> Option<PathBuf> {
    Some(folder.join(format!("lyrebird{}", std::env::consts::EXE_SUFFIX))).filter(|program| program.is_file())
}

fn bundle() -> Option<&'static Bundle> {
    BUNDLES.iter().find(|b| (b.os, b.arch) == (std::env::consts::OS, std::env::consts::ARCH))
}

fn home() -> Option<PathBuf> {
    Some(install::data()?.join("tor"))
}

/// Whether a Tor was put in `home`: this version, or another.
fn holds_one(home: &Path) -> bool {
    // (.new-…: one that was being unpacked when Chatty ended)
    let unpacked = |entry: std::fs::DirEntry| entry.path().is_dir() && !entry.file_name().to_string_lossy().starts_with('.');
    std::fs::read_dir(home).into_iter().flatten().flatten().any(unpacked)
}

/// Chatty's own Tor for this computer in `home`, after checking all its files.
pub fn own_in(home: &Path) -> Result<Program, String> {
    own(home, bundle().ok_or(NO_BUNDLE)?.files)
}

fn own(home: &Path, files: &[File]) -> Result<Program, String> {
    let folder = home.join(VERSION);
    if !folder.is_dir() {
        return Err(format!("Chatty's own Tor is an old version, which is not safe to use any more. {}", get_another()));
    }
    let libraries = folder.join("tor");
    check(&libraries, files)
        .map_err(|why| format!("Chatty's own Tor was changed or damaged, so it is not started: {why}. {}", get_another()))?;
    Ok(bundled(libraries))
}

/// The Tor in a bundle's `tor` folder, whose files were checked.
fn bundled(folder: PathBuf) -> Program {
    Program {
        path: folder.join(format!("tor{}", std::env::consts::EXE_SUFFIX)).into_os_string(),
        transports: lyrebird(&folder.join(TRANSPORTS)),
        libraries: Some(folder),
        own: true,
    }
}

/// The Tor that can fetch a new one for `home`, whose own is old or damaged: one of the
/// `earlier` ones there, if its files are all as they were, else the one installed on this
/// computer. None: there is none, or it lacks what your bridges need.
fn way_out(home: &Path, earlier: &[Earlier]) -> Option<Program> {
    let here = earlier.iter().filter(|e| (e.os, e.arch) == (std::env::consts::OS, std::env::consts::ARCH));
    let mut kept = here.map(|e| (home.join(e.version).join("tor"), e.files));
    let kept = kept.find(|(folder, files)| check(folder, files).is_ok()).map(|(folder, _)| bundled(folder));
    let found = kept.or_else(|| recent(installed()?).ok())?;
    (found.transports.is_some() || !crate::bridges::need_disguise()).then_some(found)
}

/// Check that `folder` holds exactly `files`: plain files, with these hashes, and nothing else.
fn check(folder: &Path, files: &[File]) -> Result<(), String> {
    let mut found = 0;
    let mut folders = vec![(folder.to_owned(), String::new())];
    while let Some((folder, prefix)) = folders.pop() {
        let unreadable = |e: std::io::Error| format!("cannot read {}: {e}", folder.display());
        // (a link is neither a folder nor a file here)
        if !std::fs::symlink_metadata(&folder).map_err(unreadable)?.is_dir() {
            return Err(format!("{} is not a folder", folder.display()));
        }
        for entry in std::fs::read_dir(&folder).map_err(unreadable)? {
            let entry = entry.map_err(unreadable)?;
            let kind = entry.file_type().map_err(unreadable)?;
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            let shown = crate::protocol::printable(&name, 100);
            if kind.is_dir() && files.iter().any(|(file, _)| file.starts_with(&format!("{name}/"))) {
                folders.push((entry.path(), format!("{name}/")));
                continue;
            }
            let Some((_, hash)) = files.iter().find(|(file, _)| *file == name).filter(|_| kind.is_file()) else {
                return Err(format!("{shown} does not belong there"));
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.metadata().map_err(unreadable)?.permissions().mode();
                if ["tor", "pluggable_transports/lyrebird"].contains(&name.as_str()) && mode & 0o100 == 0 {
                    return Err(format!("{shown} may not be run"));
                }
            }
            let bytes = std::fs::read(entry.path()).map_err(|e| format!("cannot read {shown}: {e}"))?;
            if hex::encode(sha256(&bytes)) != *hash {
                return Err(format!("{shown} is not the file it should be"));
            }
            found += 1;
        }
    }
    // Every file found is a different one of the list.
    if found == files.len() {
        Ok(())
    } else {
        Err("a file is missing".into())
    }
}

/// `program`, if it is a Tor recent enough to be used.
fn recent(program: Program) -> Result<Program, String> {
    let said = version_line(&program)?;
    let name = program.path.to_string_lossy();
    let version = parse_version(&said).ok_or_else(|| format!("{name} does not say which version of Tor it is"))?;
    if version < OLDEST {
        let dotted = |v: [u32; 4]| v.map(|n| n.to_string()).join(".");
        return Err(format!(
            "{name} is Tor {}, which is not safe to use any more: Chatty needs {} or newer",
            dotted(version),
            dotted(OLDEST)
        ));
    }
    Ok(program)
}

/// What `tor --version` says first.
fn version_line(program: &Program) -> Result<String, String> {
    let name = program.path.to_string_lossy();
    let failed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => MISSING.to_owned(),
        _ => format!("cannot start {name}: {e}"),
    };
    let mut command = program.command();
    command.arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = crate::hardening::spawn(&mut command).map_err(failed)?;
    let (send, receive) = std::sync::mpsc::channel();
    if let Some(out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::Read::take(out, 4096), &mut text);
            let _ = send.send(text);
        });
    }
    let said = receive.recv_timeout(VERSION_TIME);
    let _ = child.kill(); // it is done, or it hangs
    let _ = child.wait();
    let said = said.map_err(|_| format!("{name} does not say which version of Tor it is"))?;
    Ok(String::from_utf8_lossy(&said).lines().next().unwrap_or_default().to_owned())
}

/// The version in `Tor version 0.4.9.18 (git-…).`; one before its release (`-alpha`, `-rc`) counts as the one it leads to.
fn parse_version(line: &str) -> Option<[u32; 4]> {
    let version = line.strip_prefix("Tor version ")?.split_whitespace().next()?;
    let version = version.trim_end_matches('.').split('-').next()?;
    let numbers: Vec<u32> = version.split('.').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    numbers.try_into().ok()
}

/// Whether Chatty has a Tor of its own that it will not run (an older one, or a damaged one), which
/// [`get`] can replace without asking: through a Tor, so that nobody sees it.
pub fn outdated() -> bool {
    let (None, Some(home), Some(bundle)) = (std::env::var_os("CHATTY_TOR"), home(), bundle()) else { return false };
    holds_one(&home) && own(&home, bundle.files).is_err() && way_out(&home, EARLIER).is_some()
}

const NO_BUNDLE: &str = "there is no ready-made Tor for this computer: install the 'tor' package";

/// Whether a Tor may be fetched straight from torproject.org, which whoever watches your network
/// can see, where there is no Tor to fetch it through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    Never,
    WithoutBridges,
    Yes,
}

/// Get Chatty's own Tor through the Tor that is there, and in no other way: this needs no question.
/// `progress` hears how much of it is here, in percent.
pub fn get(progress: &dyn Fn(usize)) -> Result<(), String> {
    get_by(Open::Never, progress)
}

/// As [`get`], or else straight from torproject.org: only for one who knows that Chatty is getting
/// Tor. With bridges set that is not enough, as others are not to see it: see [`get_in_the_open`].
pub fn get_asked(progress: &dyn Fn(usize)) -> Result<(), String> {
    get_by(Open::WithoutBridges, progress)
}

/// As [`get_asked`], for one who was told that others can see it, and said yes.
pub fn get_in_the_open(progress: &dyn Fn(usize)) -> Result<(), String> {
    get_by(Open::Yes, progress)
}

fn get_by(open: Open, progress: &dyn Fn(usize)) -> Result<(), String> {
    let bundle = bundle().ok_or(NO_BUNDLE)?;
    let home = home().ok_or("no folder to keep Tor in")?;
    let mut why = "there is no Tor here to get it through".to_owned();
    if let Some(program) = way_out(&home, EARLIER) {
        crate::keystore::make_private_dir(&home).map_err(|e| format!("cannot write to {}: {e}", home.display()))?;
        let got = WayOut::start(program, &home).and_then(|way| fetch(bundle, Route::Tor(way.socks.clone()), progress));
        // (that Tor has ended: its folder can go)
        match got {
            Ok(bytes) => return unpack(&bytes, &home, bundle.files),
            Err(e) => why = e,
        }
    }
    if open == Open::Yes || (open == Open::WithoutBridges && !crate::bridges::any()) {
        return get_into(&home, progress);
    }
    Err(format!("could not get the new Tor through Tor ({why}). 'chatty direct on' in a terminal asks whether to get it without"))
}

/// Get it straight from torproject.org into `home`. The program does this only by the functions above.
pub fn get_into(home: &Path, progress: &dyn Fn(usize)) -> Result<(), String> {
    let bundle = bundle().ok_or(NO_BUNDLE)?;
    unpack(&fetch(bundle, Route::Open, progress)?, home, bundle.files)
}

/// The bundle, exactly as it should be, by `route`.
fn fetch(bundle: &Bundle, route: Route, progress: &dyn Fn(usize)) -> Result<Vec<u8>, String> {
    let file = format!("tor-expert-bundle-{}-{VERSION}.tar.gz", bundle.name);
    let mut why = String::new();
    for site in SITES {
        match download(&format!("{site}/{VERSION}/{file}"), route.clone(), MAX_SIZE, TIME, progress) {
            Ok(bytes) if hex::encode(sha256(&bytes)) == bundle.hash => return Ok(bytes),
            Ok(_) => why = "what was downloaded is not the Tor that Chatty expects".into(),
            Err(e) => why = e,
        }
    }
    Err(format!("could not get Tor from torproject.org ({why})"))
}

/// Unpack a bundle whose hash was checked, with the system's own tar, and put
/// it in place in one step, if it has the `files` it should; older versions go.
fn unpack(bundle: &[u8], home: &Path, files: &[File]) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("cannot unpack Tor into {}: {e}", home.display());
    crate::keystore::make_private_dir(home).map_err(failed)?;
    let work = tempfile::Builder::new().prefix(".new-").tempdir_in(home).map_err(failed)?;
    let mut archive = tempfile::NamedTempFile::new_in(home).map_err(failed)?;
    archive.write_all(bundle).and_then(|()| archive.flush()).map_err(failed)?;
    #[cfg(windows)]
    let mut tar = {
        use std::os::windows::process::CommandExt;
        let mut tar = Command::new(install::system32().join("tar.exe"));
        tar.creation_flags(CREATE_NO_WINDOW);
        tar
    };
    #[cfg(not(windows))]
    let mut tar = Command::new("tar");
    tar.arg("-xzf")
        .arg(archive.path())
        .arg("-C")
        .arg(work.path())
        .arg("tor") // the rest (a map of countries, notes, a debug build) is not needed
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = crate::hardening::spawn(&mut tar).and_then(|tar| tar.wait_with_output()).map_err(|e| format!("cannot unpack Tor: {e}"))?;
    if !output.status.success() || !work.path().join("tor").is_dir() {
        let said = crate::protocol::printable(String::from_utf8_lossy(&output.stderr).trim(), 200);
        return Err(format!("cannot unpack Tor: {said}"));
    }
    check(&work.path().join("tor"), files).map_err(|why| format!("cannot unpack Tor: {why}"))?;
    if own(home, files).is_ok() {
        return Ok(()); // another Chatty was faster
    }
    let target = home.join(VERSION);
    if target.exists() {
        // Out of the way in one step, so that it is never half there.
        let aside = tempfile::Builder::new().prefix(".old-").tempdir_in(home).map_err(failed)?;
        std::fs::rename(&target, aside.path().join("tor")).map_err(failed)?;
    }
    std::fs::rename(work.path(), &target).map_err(failed)?;
    drop(archive);
    for entry in std::fs::read_dir(home).into_iter().flatten().flatten() {
        // (one that another Chatty is unpacking stays, too)
        let hidden = entry.file_name().to_string_lossy().starts_with('.');
        let recent = || entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|age| age < TIME));
        if entry.path() != target && !(hidden && recent()) {
            // One in use by another Chatty stays (Windows): it goes the next time.
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_copied_is_what_was_checked() {
        for bundle in BUNDLES.iter().filter(|b| b.os == "linux") {
            let libraries = bundle.files.iter().filter(|(name, _)| name.contains(".so"));
            assert_eq!(libraries.filter(|(name, _)| LIBRARIES.contains(name)).count(), LIBRARIES.len(), "all of them");
            assert_eq!(bundle.files.iter().filter(|(name, _)| name.contains(".so")).count(), LIBRARIES.len());
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tor");
        std::fs::write(&path, b"\x7fELF, but not Tor").unwrap();
        let program = |own| Program { path: path.clone().into(), libraries: None, transports: Some(path.clone()), own };
        // As if another program had changed it after it was found.
        assert!(matches!(program(true).sealed(), Err(Cannot::Now(why)) if why.contains("changed")));
        assert!(matches!(program(true).sealed_transports(), Some(Err(Cannot::Now(why))) if why.contains("changed")));
        assert!(program(false).sealed().is_ok() && program(false).sealed_transports().unwrap().is_ok());
    }

    #[test]
    fn the_pinned_files_are_well_formed() {
        let hash = |h: &str| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        for (os, arch) in [("windows", "x86_64"), ("linux", "x86_64"), ("linux", "aarch64")] {
            let bundle = BUNDLES.iter().find(|b| (b.os, b.arch) == (os, arch)).unwrap();
            assert!(hash(bundle.hash) && bundle.files.iter().all(|(_, h)| hash(h)));
            let suffix = if os == "windows" { ".exe" } else { "" };
            for program in ["tor", "pluggable_transports/lyrebird"] {
                assert!(bundle.files.iter().any(|(file, _)| *file == format!("{program}{suffix}")), "{os} {arch} {program}");
            }
            let names: std::collections::HashSet<_> = bundle.files.iter().map(|(file, _)| file).collect();
            assert_eq!(names.len(), bundle.files.len(), "each once");
        }
        assert!(VERSION.bytes().all(|c| c.is_ascii_digit() || c == b'.'));
    }

    /// Files as in a bundle, with their hashes.
    fn stand_in() -> Vec<(File, &'static str)> {
        let hash = |text: &str| -> &'static str { Box::leak(hex::encode(sha256(text.as_bytes())).into_boxed_str()) };
        let program = if cfg!(windows) { "tor.exe" } else { "tor" };
        [(program, "a tor"), ("library", "a library"), ("pluggable_transports/lyrebird", "a transport")]
            .map(|(name, text)| ((name, hash(text)), text))
            .to_vec()
    }

    fn write_bundle(folder: &Path) -> Vec<File> {
        std::fs::create_dir_all(folder.join(TRANSPORTS)).unwrap();
        let files = stand_in();
        for ((name, _), text) in &files {
            std::fs::write(folder.join(name), text).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(folder.join(name), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        }
        files.into_iter().map(|(file, _)| file).collect()
    }

    #[test]
    fn a_bundle_is_unpacked_and_replaces_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (source, home) = (dir.path().join("source"), dir.path().join("home"));
        assert!(!holds_one(&home));
        let files = write_bundle(&source.join("tor"));
        write_bundle(&home.join("1.0").join("tor"));
        assert!(holds_one(&home));
        assert!(own(&home, &files).unwrap_err().contains("old version"), "an older one is not run, even with the same files");
        let archive = dir.path().join("bundle.tar.gz");
        let made = Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(&source).arg("tor").status().unwrap();
        assert!(made.success());
        let archive = std::fs::read(&archive).unwrap();
        assert!(unpack(&archive, &home, &files[1..]).is_err(), "with a file too many it is not put in place");
        assert!(own(&home, &files).is_err());
        unpack(&archive, &home, &files).unwrap();
        assert!(own(&home, &files).unwrap().libraries.unwrap().starts_with(home.join(VERSION)));
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 1, "nothing else is left");
        assert!(unpack(b"not an archive", &home, &files).is_err());
        assert!(own(&home, &files).is_ok(), "a failure leaves the one there is");
        std::fs::write(home.join(VERSION).join("tor").join("library"), "changed").unwrap();
        assert!(own(&home, &files).is_err());
        unpack(&archive, &home, &files).unwrap();
        assert!(own(&home, &files).is_ok(), "a damaged one is replaced");
    }

    #[test]
    fn only_an_earlier_tor_that_is_as_it_was_fetches_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("1.0").join("tor");
        let files: &'static [File] = Vec::leak(write_bundle(&folder));
        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        let way = |version, os| way_out(dir.path(), &[Earlier { version, os, arch, files }]).filter(|tor| tor.libraries.is_some());
        assert_eq!(way("1.0", os).unwrap().libraries, Some(folder.clone()));
        assert!(way("1.1", os).is_none() && way("1.0", "another").is_none());
        std::fs::write(folder.join("library"), "changed").unwrap();
        assert!(way("1.0", os).is_none());
    }

    #[test]
    fn a_changed_tor_is_not_run() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(VERSION).join("tor");
        let files = write_bundle(&folder);
        let refused = |why: &str| {
            let error = own(dir.path(), &files).unwrap_err();
            assert!(error.contains("changed or damaged") && error.contains(why), "{error}");
        };
        assert!(own(dir.path(), &files).is_ok());
        for (name, _) in &files {
            let right = std::fs::read(folder.join(name)).unwrap();
            std::fs::write(folder.join(name), "another").unwrap();
            refused("is not the file it should be");
            std::fs::remove_file(folder.join(name)).unwrap();
            refused("a file is missing");
            std::fs::create_dir(folder.join(name)).unwrap();
            refused("does not belong there");
            std::fs::remove_dir(folder.join(name)).unwrap();
            std::fs::write(folder.join(name), right).unwrap();
            #[cfg(unix)]
            {
                let mode = |mode| std::fs::set_permissions(folder.join(name), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
                mode(0o600);
                if *name != "library" {
                    refused("may not be run");
                }
                mode(0o700);
            }
        }
        for added in ["libz.so.1", "pluggable_transports/more"] {
            std::fs::write(folder.join(added), "").unwrap();
            refused("does not belong there");
            std::fs::remove_file(folder.join(added)).unwrap();
        }
        std::fs::create_dir(folder.join("glibc-hwcaps")).unwrap();
        refused("does not belong there");
        std::fs::remove_dir(folder.join("glibc-hwcaps")).unwrap();
        assert!(own(dir.path(), &files).is_ok());
        #[cfg(unix)]
        {
            // the right contents, but behind a link that can lead elsewhere a moment later
            std::fs::rename(folder.join("library"), dir.path().join("aside")).unwrap();
            std::os::unix::fs::symlink(dir.path().join("aside"), folder.join("library")).unwrap();
            refused("does not belong there");
        }
    }

    #[test]
    fn a_bundled_tor_looks_for_code_only_in_its_own_folder() {
        let of = |libraries: Option<PathBuf>| {
            let own = libraries.is_some();
            let command = Program { path: "tor".into(), libraries, transports: None, own }.command();
            let set = command.get_envs().map(|(name, value)| (name.to_owned(), value.map(PathBuf::from)));
            set.collect::<std::collections::HashMap<_, _>>()
        };
        let folder = std::env::temp_dir().join("own");
        let (own, other) = (of(Some(folder.clone())), of(None));
        for name in ["OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"] {
            assert!(own[std::ffi::OsStr::new(name)].as_ref().unwrap().starts_with(&folder), "{name}");
            assert_eq!(other[std::ffi::OsStr::new(name)], None);
        }
        for name in ["LD_PRELOAD", "LD_AUDIT"] {
            assert!([&own, &other].iter().all(|set| set.get(std::ffi::OsStr::new(name)).is_none_or(Option::is_none)));
        }
    }

    #[test]
    fn versions_of_tor() {
        assert_eq!(parse_version("Tor version 0.4.9.18 (git-5c3821948ec0b73c)."), Some([0, 4, 9, 18]));
        assert_eq!(parse_version("Tor version 0.4.9.11."), Some([0, 4, 9, 11]));
        assert_eq!(parse_version("Tor version 0.5.0.1-alpha-dev (git-1)."), Some([0, 5, 0, 1]));
        for other in ["", "Tor version", "Tor version 0.4.9", "Tor version 0.4.9.x", "tor 0.4.9.18", "Tor version 0.4.9.99999999999"] {
            assert_eq!(parse_version(other), None, "{other:?}");
        }
        let accepted = |v: &[u32; 4]| *v >= OLDEST;
        assert!(![[0, 4, 9, 9], [0, 4, 8, 25], [0, 3, 99, 99]].iter().any(accepted));
        assert!([[0, 4, 9, 14], [0, 4, 9, 18], [0, 5, 0, 0], [1, 0, 0, 0]].iter().all(accepted));
    }

    #[cfg(unix)]
    #[test]
    fn another_tor_must_be_recent() {
        let dir = tempfile::tempdir().unwrap();
        let program = |says: &str| {
            let path = dir.path().join("tor");
            let _ = std::fs::remove_file(&path);
            // written under another name first: a file still open for writing cannot be run
            std::fs::write(dir.path().join("new"), format!("#!/bin/sh\necho '{says}'\n")).unwrap();
            std::fs::set_permissions(dir.path().join("new"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
            assert!(Command::new("cp").arg("-p").arg(dir.path().join("new")).arg(&path).status().unwrap().success());
            Program { path: path.into_os_string(), libraries: None, transports: None, own: false }
        };
        assert!(recent(program("Tor version 0.4.9.18.")).is_ok());
        assert!(recent(program("Tor version 0.4.8.25.")).unwrap_err().contains("0.4.9.14 or newer"));
        assert!(recent(program("not a tor")).unwrap_err().contains("which version"));
        assert_eq!(recent(Program { path: "/no/such/tor".into(), libraries: None, transports: None, own: false }), Err(MISSING.into()));
    }
}
