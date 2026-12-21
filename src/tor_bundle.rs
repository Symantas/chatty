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
//! A new version of Tor comes with a new version of Chatty: change `VERSION`
//! and `BUNDLES` together, from the `sha256sums-signed-build.txt` next to the
//! files, after checking its signature.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::crypto::sha256;
use crate::hosting::download;
use crate::install;

/// The Tor Browser release the bundle belongs to.
pub const VERSION: &str = "16.0.4";

/// For each system there is one for: its name there, and the file's SHA-256.
const BUNDLES: &[(&str, &str, &str, &str)] = &[
    ("windows", "x86_64", "windows-x86_64", "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"),
    ("linux", "x86_64", "linux-x86_64", "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7"),
    ("linux", "aarch64", "linux-aarch64", "e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98"),
];

/// Where the files are: the second keeps the older ones too.
const SITES: [&str; 2] = ["https://dist.torproject.org/torbrowser", "https://archive.torproject.org/tor-package-archive/torbrowser"];
/// Twice what the largest bundle takes now.
const MAX_SIZE: usize = 80 << 20;
const TIME: Duration = Duration::from_secs(600);

/// The `tor` to run, and the folder of its own libraries, if it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub path: OsString,
    pub libraries: Option<PathBuf>,
}

/// The Tor to run: `CHATTY_TOR`, else the one on your PATH, else Chatty's own. None: there is none.
pub fn find() -> Option<Program> {
    if let Some(path) = std::env::var_os("CHATTY_TOR") {
        return Some(Program { path, libraries: None });
    }
    let name = format!("tor{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(found) = std::env::split_paths(&path).map(|folder| folder.join(&name)).find(|p| p.is_file()) {
        return Some(Program { path: found.into_os_string(), libraries: None });
    }
    own(&home()?)
}

/// Chatty's own Tor in `home`: the version this Chatty knows, or an older one.
fn own(home: &Path) -> Option<Program> {
    let at = |folder: PathBuf| {
        let libraries = folder.join("tor");
        let program = libraries.join(format!("tor{}", std::env::consts::EXE_SUFFIX));
        program.is_file().then(|| Program { path: program.into_os_string(), libraries: Some(libraries) })
    };
    at(home.join(VERSION)).or_else(|| std::fs::read_dir(home).ok()?.flatten().find_map(|entry| at(entry.path())))
}

fn home() -> Option<PathBuf> {
    Some(install::data()?.join("tor"))
}

/// Whether Tor is Chatty's own, and older than this Chatty knows.
pub fn outdated() -> bool {
    let current = home().map(|home| home.join(VERSION));
    find().is_some_and(|tor| tor.libraries.is_some_and(|l| !current.is_some_and(|current| l.starts_with(current))))
}

/// Get Chatty's own Tor. `progress` hears how much of it is here, in percent.
pub fn get(progress: &dyn Fn(usize)) -> Result<(), String> {
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let (_, _, name, hash) = BUNDLES
        .iter()
        .find(|b| (b.0, b.1) == (os, arch))
        .ok_or("there is no ready-made Tor for this computer: install the 'tor' package")?;
    let file = format!("tor-expert-bundle-{name}-{VERSION}.tar.gz");
    let mut why = String::new();
    for site in SITES {
        match download(&format!("{site}/{VERSION}/{file}"), MAX_SIZE, TIME, progress) {
            Ok(bytes) if hex::encode(sha256(&bytes)) == *hash => return unpack(&bytes, &home().ok_or("no folder to keep Tor in")?),
            Ok(_) => why = "what was downloaded is not the Tor that Chatty expects".into(),
            Err(e) => why = e,
        }
    }
    Err(format!("could not get Tor from torproject.org ({why})"))
}

/// Unpack a bundle whose hash was checked, with the system's own tar, and put
/// it in place in one step; older versions go.
fn unpack(bundle: &[u8], home: &Path) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("cannot unpack Tor into {}: {e}", home.display());
    std::fs::create_dir_all(home).map_err(failed)?;
    let work = tempfile::Builder::new().prefix(".new-").tempdir_in(home).map_err(failed)?;
    let mut archive = tempfile::NamedTempFile::new_in(home).map_err(failed)?;
    archive.write_all(bundle).and_then(|()| archive.flush()).map_err(failed)?;
    #[cfg(windows)]
    let mut tar = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut tar = Command::new(install::system32().join("tar.exe"));
        tar.creation_flags(CREATE_NO_WINDOW);
        tar
    };
    #[cfg(not(windows))]
    let mut tar = Command::new("tar");
    let output = tar
        .arg("-xzf")
        .arg(archive.path())
        .arg("-C")
        .arg(work.path())
        .arg("tor") // the rest (a map of countries, notes, a debug build) is not needed
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot unpack Tor: {e}"))?;
    if !output.status.success() || !work.path().join("tor").is_dir() {
        let said = crate::protocol::printable(String::from_utf8_lossy(&output.stderr).trim(), 200);
        return Err(format!("cannot unpack Tor: {said}"));
    }
    let target = home.join(VERSION);
    let _ = std::fs::remove_dir_all(&target);
    std::fs::rename(work.path(), &target).map_err(failed)?;
    drop(archive);
    for entry in std::fs::read_dir(home).into_iter().flatten().flatten() {
        if entry.path() != target {
            // One in use by another Chatty stays (Windows): it goes the next time.
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_files_are_well_formed() {
        assert!(BUNDLES.iter().any(|b| (b.0, b.1) == ("windows", "x86_64")) && BUNDLES.iter().any(|b| (b.0, b.1) == ("linux", "x86_64")));
        assert!(BUNDLES.iter().all(|b| b.3.len() == 64 && b.3.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));
        assert!(VERSION.bytes().all(|c| c.is_ascii_digit() || c == b'.'));
    }

    #[test]
    fn a_bundle_is_unpacked_and_replaces_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (source, home) = (dir.path().join("source"), dir.path().join("home"));
        let program = format!("tor{}", std::env::consts::EXE_SUFFIX);
        for folder in [source.join("tor"), home.join("1.0").join("tor")] {
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(&program), "a tor").unwrap();
        }
        assert!(own(&home).unwrap().libraries.unwrap().starts_with(home.join("1.0")), "an older one is better than none");
        let archive = dir.path().join("bundle.tar.gz");
        let made = Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(&source).arg("tor").status().unwrap();
        assert!(made.success());
        unpack(&std::fs::read(&archive).unwrap(), &home).unwrap();
        assert!(own(&home).unwrap().libraries.unwrap().starts_with(home.join(VERSION)));
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 1, "nothing else is left");
        assert!(unpack(b"not an archive", &home).is_err());
        assert!(own(&home).is_some(), "a failure leaves the one there is");
    }
}
