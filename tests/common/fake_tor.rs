// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A stand-in Tor that knows several onion addresses: each leads to a port or a
//! socket file on this computer, with Tor's PROXY header, as the real Tor does.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chatty::tor::Place;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::AbortHandle;

/// A Tor that knows each person's onion address, and nothing else.
#[derive(Clone, Default)]
pub struct FakeTor {
    pub address: Arc<Mutex<Option<SocketAddr>>>,
    /// the socket file where it takes connections too, in a folder of its own
    socket: Arc<Mutex<Option<(PathBuf, tempfile::TempDir)>>>,
    /// onion -> where the inbox takes connections from Tor
    pub onions: Arc<Mutex<HashMap<String, Place>>>,
    /// onion -> where that was, once withdrawn
    gone: Arc<Mutex<HashMap<String, Place>>>,
    /// onion -> the connections made to it, to cut
    pub open: Arc<Mutex<HashMap<String, Vec<AbortHandle>>>>,
    /// every name asked for
    pub asked: Arc<Mutex<Vec<String>>>,
    /// names asked for that were not there (offline)
    pub missed: Arc<Mutex<Vec<String>>>,
    /// no dial goes through until this many have been made
    pub together: Arc<AtomicUsize>,
    /// where `fake-tor.sh` notes each onion's place (looked at when `onions` has none)
    pub folder: Arc<Mutex<Option<PathBuf>>>,
}

impl FakeTor {
    pub async fn start() -> FakeTor {
        let tor = FakeTor::default();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        *tor.address.lock().unwrap() = Some(listener.local_addr().unwrap());
        let circuits = Arc::new(AtomicU32::new(0));
        let serving = (tor.clone(), circuits.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (tor, circuit) = (serving.0.clone(), serving.1.fetch_add(1, Ordering::Relaxed) + 1);
                tokio::spawn(async move { tor.serve(client, circuit).await });
            }
        });
        #[cfg(unix)]
        {
            let folder = tempfile::tempdir().unwrap();
            let path = folder.path().join("socks");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            hands_on(&path);
            *tor.socket.lock().unwrap() = Some((path, folder));
            let serving = (tor.clone(), circuits);
            tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let (tor, circuit) = (serving.0.clone(), serving.1.fetch_add(1, Ordering::Relaxed) + 1);
                    tokio::spawn(async move { tor.serve(client, circuit).await });
                }
            });
        }
        tor
    }

    pub fn address(&self) -> SocketAddr {
        self.address.lock().unwrap().unwrap()
    }

    /// `CHATTY_TEST_SOCKS` for `fake-tor.sh`: its socket file where Chatty's Tor has one, else its port.
    pub fn socks(&self) -> String {
        match &*self.socket.lock().unwrap() {
            Some((path, _)) if cfg!(target_os = "linux") => path.to_str().unwrap().to_owned(),
            _ => self.address().port().to_string(),
        }
    }

    /// Wait until someone has asked for `onion` and found it offline.
    pub async fn missed(&self, onion: &str) {
        assert!(super::common::until(|| self.missed.lock().unwrap().iter().any(|n| n == onion)).await, "nobody dialed {onion}");
    }

    pub fn publish(&self, onion: &str, place: &Place) {
        self.onions.lock().unwrap().insert(onion.to_owned(), place.clone());
    }

    pub fn withdraw(&self, onion: &str) {
        if let Some(place) = self.onions.lock().unwrap().remove(onion) {
            self.gone.lock().unwrap().insert(onion.to_owned(), place);
        }
    }

    /// Where a withdrawn `onion` led.
    pub fn withdrawn(&self, onion: &str) -> Place {
        self.gone.lock().unwrap()[onion].clone()
    }

    fn place_of(&self, onion: &str) -> Option<Place> {
        let known = self.onions.lock().unwrap().get(onion).cloned();
        known.or_else(|| {
            let noted = std::fs::read_to_string(self.folder.lock().unwrap().as_ref()?.join(onion)).ok()?;
            let noted = noted.trim();
            #[cfg(unix)]
            if noted.starts_with('/') {
                return Some(Place::Socket(noted.into()));
            }
            noted.parse().ok().map(Place::here)
        })
    }

    /// Drop every connection to `onion` (it stays published).
    pub fn cut(&self, onion: &str) {
        for task in self.open.lock().unwrap().remove(onion).unwrap_or_default() {
            task.abort();
        }
    }

    async fn serve(&self, mut client: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, circuit: u32) {
        let mut greeting = [0u8; 3];
        client.read_exact(&mut greeting).await.unwrap();
        client.write_all(&[5, 2]).await.unwrap();
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await.unwrap();
        let mut skip = vec![0u8; head[1] as usize];
        client.read_exact(&mut skip).await.unwrap();
        let mut length = [0u8; 1];
        client.read_exact(&mut length).await.unwrap();
        let mut skip = vec![0u8; length[0] as usize];
        client.read_exact(&mut skip).await.unwrap();
        client.write_all(&[1, 0]).await.unwrap();
        let mut request = [0u8; 4];
        client.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 3], "a name, never an address looked up outside Tor");
        client.read_exact(&mut length).await.unwrap();
        let mut name = vec![0u8; length[0] as usize];
        client.read_exact(&mut name).await.unwrap();
        let name = String::from_utf8(name).unwrap();
        let mut port = [0u8; 2];
        client.read_exact(&mut port).await.unwrap();
        self.asked.lock().unwrap().push(name.clone());
        let together = self.together.load(Ordering::Relaxed);
        assert!(super::common::until(|| self.asked.lock().unwrap().len() >= together).await, "fewer than {together} dials were made");
        let Some(inbox) = self.place_of(&name) else {
            self.missed.lock().unwrap().push(name);
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await; // host unreachable
            return;
        };
        let Ok(mut relay) = inbox.dial().await else { return };
        let header =
            format!("PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 7878\r\n", circuit >> 16, circuit & 0xffff, circuit & 0xffff);
        relay.write_all(header.as_bytes()).await.unwrap();
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
        let carrying = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
        });
        let mut open = self.open.lock().unwrap();
        if self.place_of(&name).is_none() {
            carrying.abort(); // withdrawn meanwhile: whoever cuts it doesn't know of this one
        }
        open.entry(name).or_default().push(carrying.abort_handle());
    }
}

/// Write the program with which `fake-tor.sh` takes connections itself and hands them on to `socks`: this
/// test program, which runs only [`takes_connections_for_tor`] then.
#[cfg(unix)]
fn hands_on(socks: &std::path::Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let (own, socks) = (std::env::current_exe().unwrap(), socks.to_str().unwrap());
    let script = format!(
        "#!/bin/sh\nCHATTY_TEST_TAKES=\"$1\" CHATTY_TEST_HANDS_ON='{socks}' exec '{}' --exact fake_tor::takes_connections_for_tor\n",
        own.display()
    );
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o755).open(format!("{socks}.sh"));
    std::io::Write::write_all(&mut file.unwrap(), script.as_bytes()).unwrap();
}

/// No test, but a part of `fake-tor.sh`. It ends with that.
#[cfg(unix)]
#[test]
fn takes_connections_for_tor() {
    use std::os::unix::{net::UnixListener, net::UnixStream, process::parent_id};
    let (Some(here), Some(on)) = (std::env::var_os("CHATTY_TEST_TAKES"), std::env::var_os("CHATTY_TEST_HANDS_ON")) else { return };
    let (listener, tor) = (UnixListener::bind(here).unwrap(), parent_id());
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(network) = UnixStream::connect(&on) else { continue };
            for (mut from, mut to) in [(client.try_clone().unwrap(), network.try_clone().unwrap()), (network, client)] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    while parent_id() == tor {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A valid v3 onion address for a test name.
pub fn onion(name: &str) -> String {
    format!("{name:a<54}id.onion")
}
