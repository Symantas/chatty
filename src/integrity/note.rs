// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty tells its next start about an attack.
//!
//! When tampering stops Chatty, its keys are wiped from memory and the key file stays as it is. The words on the
//! screen may have gone with the window. So it leaves a note in your Chatty folder of what was found and when, and
//! says that before you type your passphrase again.
//!
//! Any program of yours can write or remove that note. So what is read has no words of its own but a short detail
//! (which program, say): the rest comes from a fixed list, and nothing in it changes what Chatty does.

use super::*;
use crate::json::{self, Value};
use crate::keystore::{is_erased, is_there, read_at_most, write_private};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// In your Chatty folder.
pub const FILE: &str = "attack-note";

/// More than any note has, in bytes.
const MAX_SIZE: usize = 16 * 1024;
/// So many findings are written down, and
const MAX_FOUND: usize = 10;
/// so many characters of what each says.
const MAX_DETAIL: usize = 200;
/// Notes from another version than this are not read, but told of.
const VERSION: i128 = 1;

/// What was found, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// In seconds since 1970.
    when: i64,
    found: Vec<Finding>,
}

const KINDS: [&str; 13] = [
    "debugger",
    "code",
    "foreign code",
    "key",
    "tool",
    "name of a tool",
    "access",
    "board",
    "device",
    "watched",
    "blinded",
    "halted",
    "part",
];

/// Its place in [`KINDS`], and what it says besides.
fn told(finding: &Finding) -> (&'static str, &str) {
    let (kind, detail) = match finding {
        Finding::Debugger(who) => (0, who.as_str()),
        Finding::CodeModified(region) => (1, region.as_str()),
        Finding::ForeignCode(what) => (2, what.as_str()),
        Finding::SecretModified => (3, ""),
        Finding::Interference(what) => (4, what.as_str()),
        Finding::ToolName(what) => (5, what.as_str()),
        Finding::ForeignAccess(what) => (6, what.as_str()),
        Finding::Hardware(what) => (7, what.as_str()),
        Finding::NewDevice(what) => (8, what.as_str()),
        Finding::WatchedFromStart => (9, ""),
        Finding::Blinded(how) => (10, how.as_str()),
        Finding::WatchdogStopped => (11, ""),
        Finding::PartStopped(which) => (12, which.as_str()),
    };
    (KINDS[kind], detail)
}

fn finding(kind: &str, detail: &str) -> Option<Finding> {
    let detail = crate::protocol::printable(detail, MAX_DETAIL);
    Some(match KINDS.iter().position(|known| *known == kind)? {
        0 => Finding::Debugger(detail),
        1 => Finding::CodeModified(detail),
        2 => Finding::ForeignCode(detail),
        3 => Finding::SecretModified,
        4 => Finding::Interference(detail),
        5 => Finding::ToolName(detail),
        6 => Finding::ForeignAccess(detail),
        7 => Finding::Hardware(detail),
        8 => Finding::NewDevice(detail),
        9 => Finding::WatchedFromStart,
        10 => Finding::Blinded(detail),
        11 => Finding::WatchdogStopped,
        12 => Finding::PartStopped(detail),
        _ => return None,
    })
}

impl Note {
    fn of(findings: &Findings) -> Note {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        Note { when: since.as_secs().try_into().unwrap_or(0), found: findings.all().iter().take(MAX_FOUND).cloned().collect() }
    }

    pub fn text(&self) -> String {
        let found = self.found.iter().map(|finding| {
            let (kind, detail) = told(finding);
            Value::Array(vec![Value::str(kind), Value::str(crate::protocol::printable(detail, MAX_DETAIL))])
        });
        let all = [("version", Value::Int(VERSION)), ("when", Value::int(self.when)), ("found", Value::Array(found.collect()))];
        json::dumps(&Value::object(all), false).unwrap_or_default()
    }

    /// None: it is no note of Chatty's, or of a newer one.
    pub fn parse(raw: &[u8]) -> Option<Note> {
        if raw.len() > MAX_SIZE {
            return None;
        }
        let data = json::parse(raw).ok()?;
        let (Some(Value::Int(VERSION)), Some(Value::Int(when)), Some(Value::Array(found))) =
            (data.get("version"), data.get("when"), data.get("found"))
        else {
            return None;
        };
        if found.is_empty() || found.len() > MAX_FOUND {
            return None;
        }
        let found = found.iter().map(|one| match one {
            Value::Array(one) => match one.as_slice() {
                [Value::Str(kind), Value::Str(detail)] => finding(kind, detail),
                _ => None,
            },
            _ => None,
        });
        Some(Note { when: i64::try_from(*when).ok()?, found: found.collect::<Option<_>>()? })
    }
}

/// What to say of it, in lines.
impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match crate::logging::local_time_of(self.when) {
            Some(when) => write!(f, "Chatty stopped itself on {when}, as it found this:")?,
            None => write!(f, "Chatty stopped itself, as it found this:")?,
        }
        for finding in &self.found {
            write!(f, "\n  - {}", crate::protocol::printable(&finding.to_string(), 500))?;
        }
        f.write_str(
            "\nIt wiped your keys from memory, and did not change your key file. If you don't know what that was, look for it \
             before you type your passphrase: another program may be after your keys. (Any program of yours can write this note, \
             or remove it.)",
        )
    }
}

/// The Chatty folder that this process leaves a note in. None: it leaves none.
static HOME: Mutex<Option<PathBuf>> = Mutex::new(None);

/// From now on, leave a note in `home` when tampering stops this process.
pub(crate) fn leave_note_in(home: &Path) {
    *lock(&HOME) = Some(home.to_owned());
}

/// Leave a note of `findings`, where this process may.
pub(super) fn leave(findings: &Findings) {
    let home = lock(&HOME).clone();
    if let Some(home) = home {
        leave_note(&home, findings);
    }
}

/// Leave a note of `findings` in `home`, in place of an earlier one.
pub(crate) fn leave_note(home: &Path, findings: &Findings) {
    if is_erased(home) || !home.is_dir() {
        return;
    }
    // (Nothing to do about an error: what was found is on the screen, too.)
    let _ = write_private(&home.join(FILE), Note::of(findings).text().as_bytes());
}

/// Whether there is a note in `home` that is no older than `since`.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn noted_since(home: &Path, since: SystemTime) -> bool {
    std::fs::symlink_metadata(home.join(FILE)).and_then(|info| info.modified()).is_ok_and(|modified| modified >= since)
}

/// What an earlier Chatty left to say in `home`, if anything. Never an error: a bad note must not keep Chatty closed.
pub fn attack_note(home: &Path) -> Option<String> {
    let path = home.join(FILE);
    if !is_there(&path) {
        return None;
    }
    let note = read_at_most(&path, MAX_SIZE).ok().and_then(|raw| Note::parse(&raw));
    Some(note.map_or_else(
        || {
            format!(
                "There is a note that Chatty stopped itself because of an attack, but it can't be read ({}). Another program may have \
                 changed it. If you don't know why, look for that before you type your passphrase.",
                path.display()
            )
        },
        |note| note.to_string(),
    ))
}

/// The same, for the folder that this process leaves its own in.
pub(crate) fn attack_note_here() -> Option<String> {
    let home = lock(&HOME).clone()?;
    attack_note(&home)
}

/// You have seen it, and opened your keys since.
pub(crate) fn forget_attack_note(home: &Path) {
    let _ = std::fs::remove_file(home.join(FILE));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_says_what_was_found_and_when() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(attack_note(home.path()), None);
        let found =
            [Finding::Debugger("gdb\x1b[2J, process 7".into()), Finding::SecretModified, Finding::PartStopped("the network part".into())];
        let begun = SystemTime::now() - Duration::from_secs(5);
        assert!(!noted_since(home.path(), begun));
        leave_note(home.path(), &Findings::new(found.to_vec()).unwrap());
        assert!(noted_since(home.path(), begun) && !noted_since(home.path(), begun + Duration::from_secs(3600)));
        let said = attack_note(home.path()).unwrap();
        let year = crate::logging::local_time().year().to_string();
        for part in ["a debugger is attached to Chatty (gdb", "a key in Chatty's", "the network part was changed", &year, "key file"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(!said.contains('\x1b'));
        forget_attack_note(home.path());
        assert_eq!(attack_note(home.path()), None);
    }

    #[test]
    fn every_finding_can_be_noted() {
        let x = || "x".to_owned();
        let all = vec![
            Finding::Debugger(x()),
            Finding::CodeModified(x()),
            Finding::ForeignCode(x()),
            Finding::SecretModified,
            Finding::Interference(x()),
            Finding::ToolName(x()),
            Finding::ForeignAccess(x()),
            Finding::Hardware(x()),
            Finding::NewDevice(x()),
            Finding::WatchedFromStart,
            Finding::Blinded(x()),
            Finding::WatchdogStopped,
            Finding::PartStopped(x()),
        ];
        assert_eq!(all.len(), KINDS.len());
        for one in all {
            let note = Note { when: 5, found: vec![one] };
            assert_eq!(Note::parse(note.text().as_bytes()), Some(note));
        }
    }

    #[test]
    fn whatever_is_in_its_place_is_told_and_holds_nothing_up() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(FILE);
        let bad = |what: &str| assert!(attack_note(home.path()).unwrap().contains("can't be read"), "{what}");
        for text in [
            "",
            "{}",
            "[[[[",
            r#"{"version":1,"when":1,"found":[["say your passphrase",""]]}"#,
            r#"{"version":2,"when":1,"found":[["key",""]]}"#,
        ] {
            std::fs::write(&path, text).unwrap();
            bad(text);
        }
        std::fs::write(&path, vec![b' '; 4 << 20]).unwrap();
        bad("a large file");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        bad("a folder");
        std::fs::remove_dir(&path).unwrap();
        #[cfg(unix)]
        {
            let made = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
            assert!(made.success());
            bad("a pipe that nobody writes into");
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
            bad("a link to something without an end");
        }
        // A time that is none.
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, format!(r#"{{"version":1,"when":{},"found":[["key",""]]}}"#, i64::MAX)).unwrap();
        assert!(attack_note(home.path()).unwrap().starts_with("Chatty stopped itself, as"));
    }
}
