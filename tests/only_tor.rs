// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Whatever leaves this computer goes through Tor. `a_chat_sends_nothing_past_this_computer_but_through_tor`
//! in cli.rs watches a chat do so; this lists every place in the source that opens a connection or
//! looks up a name, so that a new one is noticed, and thought about.

use std::collections::BTreeMap;
use std::path::Path;

/// What opens a connection, or looks up a name.
const WAYS: [&str; 10] = [
    "TcpStream::connect",
    "UdpSocket",
    "TcpSocket",
    "UnixStream",
    "UnixDatagram",
    "to_socket_addrs",
    "lookup_host",
    "getaddrinfo",
    "libc::connect",
    "Route::Open",
];

/// Where that is right: the file, what it uses, and how often.
const KNOWN: [(&str, &str, usize); 9] = [
    // The first download of Tor, which is asked for; and the list of a release, when a locked Chatty
    // upgrades itself: the installer that starts that has just got the release itself, as openly.
    ("download.rs", "Route::Open", 2),
    ("download.rs", "TcpStream::connect", 1),       // for these
    ("download.rs", "to_socket_addrs", 1),          // for these
    ("tor.rs", "TcpStream::connect", 1),            // `dial_here`: to this computer only
    ("tor.rs", "UnixStream", 5),                    // `Place::dial`: a socket file in Chatty's folder, its type, and `connect_to_own`
    ("download.rs", "UnixStream", 1),               // the timeouts of such a connection
    ("parts/launcher.rs", "TcpStream::connect", 1), // the first of these, for the network part
    ("parts/channel.rs", "UnixStream", 3),          // between two of Chatty's own processes
    ("tor_bundle.rs", "Route::Open", 1),            // the first download of Tor
];

fn count(folder: &Path, root: &Path, found: &mut BTreeMap<(String, &str), usize>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count(&path, root, found);
        } else if path.extension().is_some_and(|ending| ending == "rs") && !path.ends_with("tests.rs") {
            let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            let program = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
            let name = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            for line in program.lines().filter(|line| !line.trim_start().starts_with("//") && !line.starts_with("use ")) {
                for way in WAYS.into_iter().filter(|way| line.contains(way)) {
                    *found.entry((name.clone(), way)).or_default() += 1;
                }
            }
        }
    }
}

#[test]
fn every_way_out_is_known() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    count(&root, &root, &mut found);
    let known: BTreeMap<_, _> = KNOWN.into_iter().map(|(file, way, times)| ((file.to_owned(), way), times)).collect();
    assert_eq!(found, known, "a connection or look-up that is new, or gone: is it to this computer only? Then add it here");
}

/// What you type is read by `secret_input`, which keeps no copy of it, and nowhere else: not by crossterm (which
/// also reads when it is asked where the cursor is), nor through the buffer of `std::io::stdin`.
#[test]
fn only_one_place_reads_what_you_type() {
    const READS: [&str; 7] =
        ["event::read(", "event::poll(", "cursor::position", "ratatui::init", "ratatui::try_init", "stdin().lock", "stdin().read"];
    fn look(folder: &Path) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                look(&path);
            } else if path.extension().is_some_and(|ending| ending == "rs") && !path.ends_with("tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
                let program = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
                for (number, line) in program.lines().enumerate().filter(|(_, line)| !line.trim_start().starts_with("//")) {
                    assert!(!READS.iter().any(|way| line.contains(way)), "{}:{}: {line}", path.display(), number + 1);
                }
            }
        }
    }
    look(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
}
