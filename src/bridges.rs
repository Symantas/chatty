// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Bridges: ways into Tor for places where Tor is blocked, or where using it stands out.
//!
//! A bridge is a Tor relay that is on no public list, and most disguise the
//! connection to them as something else (obfs4, WebTunnel, Snowflake, meek).
//! You get them from <https://bridges.torproject.org> or from Tor Browser, and
//! put them, one on each line, in `bridges.txt` in your Chatty folder. When you next
//! unlock Chatty it takes them over into your signed store ([`follow`]): from then on
//! no other program can change or remove them, and `chatty bridges` does. The file
//! that `CHATTY_BRIDGES` names comes before those. A line that is only `obfs4`, `snowflake` or
//! `meek` stands for the public ones that come with Chatty's own Tor.
//!
//! They apply to every Tor that Chatty starts itself. Chatty never goes on
//! without them: if they are there but cannot be used, Tor does not start.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use crate::keystore::KeyStore;
use crate::tor_bundle::Program;

/// The file's name, in your Chatty folder.
pub const FILE: &str = "bridges.txt";
/// Far more than anyone has.
const MAX_FILE: usize = 32 * 1024;
const MAX_BRIDGES: usize = 50;
/// Tor's own limit is 4096 for a whole line.
const MAX_LINE: usize = 2000;
/// Tor hands a bridge's options to lyrebird as a SOCKS login: 255 bytes each for name and password.
const MAX_OPTIONS: usize = 510;
/// The disguises that lyrebird, the program for them, knows.
const TRANSPORTS: [&str; 4] = ["obfs4", "webtunnel", "snowflake", "meek_lite"];
/// Those that come with public bridges.
const PUBLIC: [&str; 3] = ["obfs4", "snowflake", "meek"];

/// The bridges to use: at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bridges {
    /// As in Tor's `Bridge` setting, checked.
    lines: Vec<String>,
    /// Names of [`PUBLIC`] ones.
    public: Vec<&'static str>,
}

/// What your store says, once it was unlocked ([`follow`]).
static KEPT: Mutex<Option<Kept>> = Mutex::new(None);

#[derive(Clone, Debug)]
struct Kept {
    bridges: Result<Option<Bridges>, String>,
    /// What you should know about them, until it was told.
    note: Option<String>,
}

/// What the launcher of a chat was told (`crate::parts`): the only ones for as long as it runs.
#[cfg(any(target_os = "linux", windows))]
static ONLY: std::sync::OnceLock<Result<Option<Bridges>, String>> = std::sync::OnceLock::new();

/// Use these, and never look for others again.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn use_only(bridges: Result<Option<Bridges>, String>) {
    let _ = ONLY.set(bridges);
}

fn kept() -> std::sync::MutexGuard<'static, Option<Kept>> {
    KEPT.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Use the bridges in `store`, just unlocked, from now on. The first time, those in
/// `bridges.txt` are taken over into it. What is wrong is said when Tor is to start.
pub fn follow(store: &KeyStore) {
    let found = keep(store, &crate::cli::default_home());
    *kept() = Some(found);
}

/// What you should know about your bridges, once.
pub fn take_note() -> Option<String> {
    if let Some(file) = named() {
        return Some(format!(
            "the variable CHATTY_BRIDGES has Chatty reach Tor through the bridges in {}, not yours. If you did not set that, unset it",
            file.display()
        ));
    }
    kept().as_mut()?.note.take()
}

fn keep(store: &KeyStore, usual: &Path) -> Kept {
    let inbox = store.home.join("inbox");
    let in_files = Bridges::find_in(None, &[Some(&inbox), Some(&store.home), Some(usual)]);
    let signed = match store.bridges() {
        Ok(signed) => signed,
        Err(e) => return Kept { bridges: Err(format!("cannot read your bridges: {e}")), note: None },
    };
    if let Some(text) = signed {
        let bridges = Bridges::parse(&text).map_err(|why| format!("cannot use the bridges in your store: {why}"));
        let same = matches!((&bridges, &in_files), (_, Ok(None))) || matches!((&bridges, &in_files), (Ok(a), Ok(Some(b))) if a == b);
        let note = (!same).then(|| {
            format!("{FILE} is not what Chatty uses: your bridges are in your signed store. If you changed it: chatty bridges set FILE. If not, remove it")
        });
        return Kept { bridges: bridges.map(Some), note };
    }
    let note = match &in_files {
        Ok(Some(bridges)) => Some(match store.set_bridges(Some(&bridges.text())) {
            Ok(()) => format!("your bridges from {FILE} ({}) are in your signed store now. To change them: chatty bridges", bridges.len()),
            Err(e) => format!("your bridges could not be put into your signed store: {e}. Chatty uses {FILE}"),
        }),
        _ => None,
    };
    Kept { bridges: in_files, note }
}

/// Forget the bridges in `store`. A `bridges.txt` would be taken over again: it gets another name, returned.
pub fn forget(store: &KeyStore) -> Result<Vec<PathBuf>, String> {
    forget_with(store, &crate::cli::default_home())
}

fn forget_with(store: &KeyStore, usual: &Path) -> Result<Vec<PathBuf>, String> {
    let mut moved = Vec::new();
    for folder in [store.home.join("inbox"), store.home.clone()] {
        let (file, aside) = (folder.join(FILE), folder.join("old-bridges.txt"));
        if std::fs::symlink_metadata(&file).is_ok() {
            std::fs::rename(&file, &aside).map_err(|e| format!("cannot rename {}: {e}", file.display()))?;
            moved.push(aside);
        }
    }
    // (that one may be another store's)
    if std::fs::symlink_metadata(usual.join(FILE)).is_ok() {
        return Err(format!("{} would be used again: move it away first", usual.join(FILE).display()));
    }
    store.set_bridges(None).map_err(|e| e.to_string())?;
    Ok(moved)
}

impl Bridges {
    /// The bridges you set. Until your store was unlocked: for the inbox in `relay_dir`, in that
    /// folder, in the Chatty folder it is in, or in your usual Chatty folder. None: you set none.
    pub fn find(relay_dir: &Path) -> Result<Option<Bridges>, String> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(only) = ONLY.get() {
            return only.clone();
        }
        if let (None, Some(kept)) = (named(), kept().as_ref()) {
            return kept.bridges.clone();
        }
        // (Any other folder around it may be one where others can put files.)
        let home = relay_dir.parent().filter(|folder| folder.join("identity.key").is_file());
        let usual = crate::cli::default_home();
        Self::find_in(named(), &[Some(relay_dir), home, Some(&usual)])
    }

    fn find_in(named: Option<PathBuf>, folders: &[Option<&Path>]) -> Result<Option<Bridges>, String> {
        if let Some(path) = named {
            if path.as_os_str().is_empty() {
                return Err("CHATTY_BRIDGES is set, but names no file: name one, or unset it".into());
            }
            return Self::read(&path).map(Some);
        }
        for folder in folders.iter().flatten() {
            let path = folder.join(FILE);
            // (a link that leads nowhere is there, too)
            match std::fs::symlink_metadata(&path) {
                Ok(_) => return Self::read(&path).map(Some),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot read your bridges in {}: {e}", path.display())),
            }
            if let Some(other) = misnamed(folder)? {
                return Err(format!(
                    "{} looks like your bridges, but they are only used from {FILE}: rename it (or call it something else)",
                    other.display()
                ));
            }
        }
        Ok(None)
    }

    /// The bridges in the file at `path`.
    pub fn read(path: &Path) -> Result<Bridges, String> {
        let failed = |why: String| format!("cannot use your bridges in {}: {why}. Tor is not started without them", path.display());
        let mut text = Vec::new();
        let file = std::fs::File::open(path).map_err(|e| failed(e.to_string()))?;
        std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_FILE as u64 + 1), &mut text).map_err(|e| failed(e.to_string()))?;
        if text.len() > MAX_FILE {
            return Err(failed("the file is too large".into()));
        }
        let text = String::from_utf8(text).map_err(|_| failed("it is not plain text (UTF-8)".into()))?;
        Self::parse(&text).map_err(failed)
    }

    /// Read a list of bridges: one on each line, with or without `Bridge` before it. Lines that start with `#` are notes.
    pub fn parse(text: &str) -> Result<Bridges, String> {
        let mut bridges = Bridges { lines: Vec::new(), public: Vec::new() };
        for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let wrong = |why: &str| format!("line {}: {why}", number + 1);
            if let Some(name) = PUBLIC.into_iter().find(|name| line.eq_ignore_ascii_case(name)) {
                bridges.public.push(name);
                continue;
            }
            let bridge = check_bridge(line).map_err(|why| wrong(&why))?;
            // Tor would quietly use the last one only.
            if bridges.lines.iter().any(|other| place(other) == place(&bridge)) {
                return Err(wrong("the same bridge is there twice"));
            }
            bridges.lines.push(bridge);
            if bridges.lines.len() > MAX_BRIDGES {
                return Err(wrong("too many bridges"));
            }
        }
        bridges.public.sort_unstable();
        bridges.public.dedup();
        if bridges.len() == 0 {
            return Err("there are none in it".into());
        }
        Ok(bridges)
    }

    /// The list, a line each, as [`parse`](Self::parse) takes it.
    pub fn text(&self) -> String {
        self.public.iter().copied().chain(self.lines.iter().map(String::as_str)).collect::<Vec<_>>().join("\n")
    }

    /// How many you set: each kind of public ones counts as one.
    #[allow(clippy::len_without_is_empty)] // never empty
    pub fn len(&self) -> usize {
        self.lines.len() + self.public.len()
    }

    /// All bridges, the public ones that come with `program` too.
    fn all(&self, program: &Program) -> Result<Vec<String>, String> {
        let mut lines = self.lines.clone();
        if !self.public.is_empty() {
            let known = program.libraries.as_ref().map(|folder| folder.join("pluggable_transports").join("pt_config.json"));
            let known = known.ok_or("the public bridges come with Chatty's own Tor only: put lines from bridges.torproject.org instead")?;
            let text = std::fs::read(&known).map_err(|e| format!("cannot read {}: {e}", known.display()))?;
            for name in &self.public {
                lines.extend(public_bridges(&text, name)?);
            }
        }
        Ok(lines)
    }

    /// The disguises that these bridges need of lyrebird.
    pub fn disguises(&self, program: &Program) -> Result<Vec<String>, String> {
        let lines = self.all(program)?;
        let needed: std::collections::BTreeSet<&str> = lines.iter().filter_map(|line| transport(line)).collect();
        Ok(needed.into_iter().map(str::to_owned).collect())
    }

    /// The settings that have `program`, about to be run by `command`, use these bridges and nothing else.
    pub fn settings(&self, program: &Program, command: &mut Command) -> Result<String, String> {
        self.settings_with(program, command, None)
    }

    /// The same, with a lyrebird that runs already: its `ports`, for all [`disguises`](Self::disguises).
    pub fn settings_with(&self, program: &Program, command: &mut Command, ports: Option<&Ports>) -> Result<String, String> {
        let lines = self.all(program)?;
        let mut settings = String::from("UseBridges 1\n");
        if let Some(ports) = ports {
            for (name, port) in ports {
                settings.push_str(&format!("ClientTransportPlugin {name} socks5 {port}\n"));
            }
        } else if lines.iter().any(|line| transport(line).is_some()) {
            const MISSING: &str = "your bridges need lyrebird, which comes with Chatty's own Tor; this Tor has none";
            let lyrebird = program.transports.as_ref().ok_or(MISSING)?;
            let (Some(folder), Some(name)) = (lyrebird.parent(), lyrebird.file_name().and_then(|n| n.to_str())) else {
                return Err(MISSING.into());
            };
            // Tor splits this setting at spaces, and the folder's name may have some: run it from there.
            command.current_dir(folder);
            let here = if cfg!(windows) { ".\\" } else { "./" };
            settings.push_str(&format!("ClientTransportPlugin {} exec {here}{name}\n", TRANSPORTS.join(",")));
        }
        for line in lines {
            settings.push_str(&format!("Bridge {line}\n"));
        }
        Ok(settings)
    }
}

/// Where a lyrebird that runs takes connections for each disguise, on this computer.
pub type Ports = std::collections::BTreeMap<String, SocketAddr>;

/// What lyrebird says in a line while it starts.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    /// It takes connections for this disguise here.
    Port(String, SocketAddr),
    /// It opened all it could.
    Done,
    /// It cannot go on, or not with a disguise.
    Failed,
    /// Nothing that Chatty needs to know.
    Other,
}

/// Read a line of lyrebird's, as Tor's specification of pluggable transports has them.
pub fn hear(line: &str) -> Said {
    let words: Vec<&str> = line.split_ascii_whitespace().collect();
    match words[..] {
        ["CMETHOD", name, "socks5", address, ..] => match address.parse::<SocketAddr>() {
            Ok(address) if TRANSPORTS.contains(&name) && address.ip().is_loopback() && address.port() != 0 => {
                Said::Port(name.to_owned(), address)
            }
            _ => Said::Failed,
        },
        ["CMETHODS", "DONE"] => Said::Done,
        ["CMETHOD" | "CMETHOD-ERROR" | "ENV-ERROR" | "VERSION-ERROR" | "PROXY-ERROR", ..] => Said::Failed,
        _ => Said::Other,
    }
}

/// The file `CHATTY_BRIDGES` names.
pub fn named() -> Option<PathBuf> {
    std::env::var_os("CHATTY_BRIDGES").map(PathBuf::from)
}

/// Whether you set bridges, or there is what looks like them.
pub fn any() -> bool {
    !matches!(Bridges::find(&crate::cli::default_home()), Ok(None))
}

/// Whether those need lyrebird, the program for disguises.
pub fn need_disguise() -> bool {
    let bridges = Bridges::find(&crate::cli::default_home());
    bridges.is_ok_and(|b| b.is_some_and(|b| !b.public.is_empty() || b.lines.iter().any(|line| transport(line).is_some())))
}

/// A file in `folder` that was meant to be [`FILE`], as `Bridges.txt` or `bridges.txt.txt`
/// (Windows hides the ending). Ignoring it would mean no bridges, unnoticed.
fn misnamed(folder: &Path) -> Result<Option<PathBuf>, String> {
    let unreadable = |e: std::io::Error| format!("cannot look for your bridges in {}: {e}", folder.display());
    let entries = match std::fs::read_dir(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        entries => entries.map_err(unreadable)?,
    };
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        if entry.file_name().to_string_lossy().to_ascii_lowercase().starts_with("bridge") && !entry.path().is_dir() {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

/// The address and fingerprint in a checked line: what tells bridges apart to Tor.
fn place(line: &str) -> Vec<String> {
    let words = line.split(' ').skip(usize::from(transport(line).is_some())).take(2);
    words.filter(|word| !word.contains('=')).map(str::to_ascii_uppercase).collect()
}

/// The bridges of one kind in the bundle's `pt_config.json`.
fn public_bridges(config: &[u8], name: &str) -> Result<Vec<String>, String> {
    let config: serde_json::Value = serde_json::from_slice(config).map_err(|e| format!("cannot read Tor's list of public bridges: {e}"))?;
    let lines = config["bridges"][name].as_array().filter(|lines| !lines.is_empty());
    let lines = lines.ok_or_else(|| format!("this Tor comes with no public {name} bridges"))?;
    let check = |line: &serde_json::Value| check_bridge(line.as_str().unwrap_or_default());
    lines.iter().map(|line| check(line).map_err(|why| format!("Tor's public {name} bridges: {why}"))).collect()
}

/// The disguise a checked line names: none if it starts with an address.
fn transport(line: &str) -> Option<&str> {
    line.split(' ').next().filter(|word| TRANSPORTS.contains(word))
}

/// `[Bridge] [transport] address:port fingerprint [key=value ...]` (meek needs no fingerprint: it
/// goes to a server that TLS checks), as Tor takes it,
/// with single spaces and nothing in it that would mean something else to Tor.
fn check_bridge(line: &str) -> Result<String, String> {
    // What follows a # is a note to Tor, and quotes and backslashes have a meaning of their own.
    let plain = |c: char| c == ' ' || c == '\t' || (c.is_ascii_graphic() && !matches!(c, '#' | '"' | '\\'));
    if line.len() > MAX_LINE || !line.chars().all(plain) {
        return Err("this is not a bridge".into());
    }
    let mut words: Vec<&str> = line.split_ascii_whitespace().collect();
    if words.first().is_some_and(|word| word.eq_ignore_ascii_case("bridge")) {
        words.remove(0);
    }
    let mut rest = words.iter();
    let mut next = rest.next().copied().unwrap_or_default();
    let disguised = next.parse::<SocketAddr>().is_err();
    if disguised {
        if !TRANSPORTS.contains(&next) {
            let name = crate::protocol::printable(next, 30);
            return Err(format!("{name:?} is not a kind of bridge Chatty knows ({})", TRANSPORTS.join(", ")));
        }
        next = rest.next().copied().unwrap_or_default();
    }
    // (An address with a zone, as fe80::1%2, is for this network only, and Tor takes none.)
    if next.contains('%') || next.parse::<SocketAddr>().map_or(true, |address| address.port() == 0) {
        return Err("the bridge's address and port are missing or wrong".into());
    }
    // Without it, whoever answers at the address would be taken for the bridge.
    let meek = words.first() == Some(&"meek_lite") && rest.clone().next().is_some_and(|word| word.contains('='));
    if !meek && !rest.next().is_some_and(|word| word.len() == 40 && word.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err("the bridge's fingerprint (40 digits and letters a to f) is missing or wrong".into());
    }
    if !rest.all(|word| disguised && word.split_once('=').is_some_and(|(key, _)| !key.is_empty())) {
        return Err("there is something after the bridge's fingerprint that does not belong there".into());
    }
    let options: usize = words.iter().filter(|word| word.contains('=')).map(|word| word.len() + 1).sum();
    if options > MAX_OPTIONS {
        return Err("the bridge's options are longer than Tor takes".into());
    }
    Ok(words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINGERPRINT: &str = "0123456789ABCDEF0123456789abcdef01234567";

    fn program(libraries: Option<PathBuf>, transports: Option<PathBuf>) -> Program {
        Program { path: "tor".into(), libraries, transports, own: false }
    }

    #[test]
    fn bridge_lines() {
        let plain = format!("192.0.2.1:443 {FINGERPRINT}");
        let obfs4 = format!("obfs4 [2001:db8::1]:443 {FINGERPRINT} cert=a/b+c== iat-mode=0");
        let text = format!("\u{feff}# mine\r\n\r\n  Bridge   {plain}  \r\n{obfs4}\n");
        assert_eq!(Bridges::parse(&text), Ok(Bridges { lines: vec![plain.clone(), obfs4], public: vec![] }));
        assert_eq!(Bridges::parse("Snowflake\nobfs4\nsnowflake").unwrap().public, ["obfs4", "snowflake"]);
        for wrong in [
            "",
            "# only a note",
            "conjure",
            "192.0.2.1:443",                              // no fingerprint
            &format!("192.0.2.1 {FINGERPRINT}"),          // no port
            &format!("192.0.2.1:0 {FINGERPRINT}"),        // nor one that is none
            &format!("bridge.example:443 {FINGERPRINT}"), // a name would be looked up outside Tor
            &format!("[fe80::1%1]:443 {FINGERPRINT}"),
            &format!("{plain}\nobfs4 {plain} cert=1"),
            &format!("obfs4 {plain} a={}", "b".repeat(MAX_OPTIONS)),
            "obfs4 192.0.2.1:443 cert=1",
            &format!("obfs5 192.0.2.1:443 {FINGERPRINT}"),    // unknown to lyrebird
            &format!("{plain} cert=1"),                       // only disguises take options
            &format!("obfs4 {plain} cert"),                   // no value
            &format!("obfs4 {plain} cert=1 # note"),          // the rest would be cut off
            &format!("obfs4 {plain} cert=\"1\""),             // quotes
            &format!("obfs4 {plain} cert=\u{e9}"),            // not ASCII
            &format!("{plain}\0"),                            // nor a control character
            &format!("{plain}\nUseBridges 0"),                // another setting
            &format!("obfs4 {plain} a={}", "b".repeat(2000)), // longer than Tor takes
        ] {
            assert!(Bridges::parse(wrong).is_err(), "{wrong:?}");
        }
        let many = |n: usize| (1..=n).map(|port| format!("192.0.2.1:{port} {FINGERPRINT}\n")).collect::<String>();
        assert!(Bridges::parse(&many(MAX_BRIDGES)).is_ok() && Bridges::parse(&many(MAX_BRIDGES + 1)).is_err());
        assert!(Bridges::parse("meek_lite 192.0.2.20:80 url=https://a.example front=b.example utls=x").is_ok());
        assert!(Bridges::parse(&format!("meek_lite 192.0.2.20:80 {FINGERPRINT} url=https://a.example")).is_ok());
    }

    #[test]
    fn a_file_that_cannot_be_used_is_never_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let relay = dir.path().join("inbox");
        std::fs::create_dir(&relay).unwrap();
        let find = || Bridges::find_in(None, &[Some(&relay), None, Some(dir.path())]);
        assert_eq!(find(), Ok(None));
        assert!(Bridges::find_in(Some(dir.path().join("none")), &[]).is_err(), "a file that was named has to be there");
        assert!(Bridges::find_in(Some("".into()), &[]).unwrap_err().contains("names no file"));
        for name in ["bridges.txt.txt", "bridges", "BRIDGES.text", "bridge.txt"] {
            std::fs::write(dir.path().join(name), "snowflake").unwrap();
            assert!(find().unwrap_err().contains("rename it"), "{name}");
            std::fs::remove_file(dir.path().join(name)).unwrap();
        }
        std::fs::create_dir(dir.path().join("bridges of my town")).unwrap();
        assert_eq!(find(), Ok(None));
        for bad in [&b""[..], b"nonsense", b"\xff\xfes\0n\0", &[b'#'; MAX_FILE + 1]] {
            std::fs::write(dir.path().join(FILE), bad).unwrap();
            assert!(find().unwrap_err().contains("not started without them"));
        }
        std::fs::write(dir.path().join(FILE), "snowflake").unwrap();
        assert_eq!(find().unwrap().unwrap().public, ["snowflake"]);
        std::fs::write(relay.join(FILE), "obfs4").unwrap();
        assert_eq!(find().unwrap().unwrap().public, ["obfs4"], "the relay's own come first");
        #[cfg(unix)]
        {
            std::fs::remove_file(relay.join(FILE)).unwrap();
            std::os::unix::fs::symlink("/no/such/file", relay.join(FILE)).unwrap();
            assert!(find().is_err());
        }
    }

    #[test]
    fn a_file_is_taken_over_once_and_then_only_the_store_counts() {
        use crate::keystore::NullAnchor;
        let dir = tempfile::tempdir().unwrap();
        let (home, usual) = (dir.path().join("home"), dir.path().join("usual"));
        std::fs::create_dir_all(&usual).unwrap();
        let store = KeyStore::with_anchor(&home, Box::new(NullAnchor));
        store.create("alice", b"a passphrase").unwrap();
        let used = || keep(&store, &usual).bridges.map(|b| b.map(|b| b.text()));
        let file = home.join(FILE);
        assert_eq!(used(), Ok(None));
        std::fs::write(&file, "nonsense").unwrap();
        assert!(used().unwrap_err().contains("not started without them"));
        assert_eq!(store.bridges().unwrap(), None);

        let plain = format!("192.0.2.1:443 {FINGERPRINT}");
        std::fs::write(&file, format!("\u{feff}# caf\u{e9}\r\nBridge {plain}\r\nSnowflake\r\n")).unwrap();
        let first = keep(&store, &usual);
        assert!(first.note.unwrap().contains("signed store now"));
        let text = format!("snowflake\n{plain}");
        assert_eq!(store.bridges().unwrap(), Some(text.clone()));
        assert!(keep(&store, &usual).note.is_none(), "the same file says nothing new");
        // Whatever another program does to the file, your bridges stay.
        for other in ["obfs4", "nonsense"] {
            std::fs::write(&file, other).unwrap();
            assert_eq!(used(), Ok(Some(text.clone())));
            assert!(keep(&store, &usual).note.unwrap().contains("is not what Chatty uses"));
        }
        std::fs::remove_file(&file).unwrap();
        assert_eq!(used(), Ok(Some(text.clone())));

        std::fs::write(usual.join(FILE), "obfs4").unwrap();
        assert!(forget_with(&store, &usual).unwrap_err().contains("move it away"));
        assert_eq!(used(), Ok(Some(text)));
        std::fs::remove_file(usual.join(FILE)).unwrap();
        std::fs::write(&file, "obfs4").unwrap();
        assert_eq!(forget_with(&store, &usual), Ok(vec![home.join("old-bridges.txt")]));
        assert_eq!(used(), Ok(None), "and the file is not taken over again");
    }

    #[test]
    fn what_lyrebird_says() {
        assert_eq!(hear("CMETHOD obfs4 socks5 127.0.0.1:4242"), Said::Port("obfs4".into(), "127.0.0.1:4242".parse().unwrap()));
        assert_eq!(hear("CMETHODS DONE"), Said::Done);
        for other in ["", "VERSION 1", "STATUS TRANSPORT=obfs4", "LOG SEVERITY=notice MESSAGE=\"CMETHODS DONE\""] {
            assert_eq!(hear(other), Said::Other, "{other}");
        }
        for failed in [
            "CMETHOD obfs4 socks5 192.0.2.1:4242", // on another computer
            "CMETHOD obfs4 socks5 127.0.0.1:0",
            "CMETHOD obfs4 socks4 127.0.0.1:4242",
            "CMETHOD obfs4\nBridge socks5 127.0.0.1:1",
            "CMETHOD another socks5 127.0.0.1:4242",
            "CMETHOD-ERROR obfs4 no such transport",
            "VERSION-ERROR no-version",
        ] {
            assert_eq!(hear(failed), Said::Failed, "{failed}");
        }
    }

    #[test]
    fn settings_for_tor() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("pluggable_transports");
        std::fs::create_dir(&folder).unwrap();
        let config =
            format!(r#"{{"bridges": {{"snowflake": ["snowflake 192.0.2.3:80 {FINGERPRINT} url=https://a.example/"], "obfs4": []}}}}"#);
        std::fs::write(folder.join("pt_config.json"), config).unwrap();
        let own = program(Some(dir.path().into()), Some(folder.join("lyrebird")));
        let settings = |text: &str, program: &Program| {
            let mut command = Command::new("tor");
            let settings = Bridges::parse(text).unwrap().settings(program, &mut command)?;
            Ok::<_, String>((settings, command.get_current_dir().map(Path::to_owned)))
        };
        let plain = format!("192.0.2.1:443 {FINGERPRINT}");
        assert_eq!(settings(&plain, &program(None, None)), Ok((format!("UseBridges 1\nBridge {plain}\n"), None)));
        let (text, started_in) = settings("snowflake", &own).unwrap();
        assert!(text.contains("ClientTransportPlugin obfs4,webtunnel,snowflake,meek_lite exec "), "{text}");
        assert!(text.ends_with(&format!("Bridge snowflake 192.0.2.3:80 {FINGERPRINT} url=https://a.example/\n")), "{text}");
        assert_eq!(started_in, Some(folder));
        assert!(settings("obfs4", &own).unwrap_err().contains("no public obfs4"));
        assert!(settings("snowflake", &program(None, None)).is_err());

        // With a lyrebird that Chatty runs, Tor starts none.
        let bridges = Bridges::parse(&format!("snowflake\n{plain}")).unwrap();
        assert_eq!(bridges.disguises(&own).unwrap(), ["snowflake"]);
        let ports = Ports::from([("snowflake".to_owned(), "127.0.0.1:4242".parse().unwrap())]);
        let mut command = Command::new("tor");
        let text = bridges.settings_with(&own, &mut command, Some(&ports)).unwrap();
        assert!(text.contains("\nClientTransportPlugin snowflake socks5 127.0.0.1:4242\n") && !text.contains(" exec "), "{text}");
        assert_eq!(command.get_current_dir(), None);
        assert!(settings(&format!("obfs4 {plain} cert=1"), &program(None, None)).unwrap_err().contains("lyrebird"));
    }
}
