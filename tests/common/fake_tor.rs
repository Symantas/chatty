// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A stand-in Tor that knows several onion addresses: each leads to a port on
//! this computer, with Tor's PROXY header, as the real Tor does.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;

/// A Tor that knows each person's onion address, and nothing else.
#[derive(Clone, Default)]
pub struct FakeTor {
    pub address: Arc<Mutex<Option<SocketAddr>>>,
    /// onion -> the inbox's port for Tor
    pub onions: Arc<Mutex<HashMap<String, u16>>>,
    /// onion -> the port it had, once withdrawn
    gone: Arc<Mutex<HashMap<String, u16>>>,
    /// onion -> the connections made to it, to cut
    pub open: Arc<Mutex<HashMap<String, Vec<AbortHandle>>>>,
    /// every name asked for
    pub asked: Arc<Mutex<Vec<String>>>,
    /// names asked for that were not there (offline)
    pub missed: Arc<Mutex<Vec<String>>>,
    /// no dial goes through until this many have been made
    pub together: Arc<AtomicUsize>,
    /// where `fake-tor.sh` notes each onion's port (looked at when `onions` has none)
    pub folder: Arc<Mutex<Option<PathBuf>>>,
}

impl FakeTor {
    pub async fn start() -> FakeTor {
        let tor = FakeTor::default();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        *tor.address.lock().unwrap() = Some(listener.local_addr().unwrap());
        let serving = tor.clone();
        tokio::spawn(async move {
            let mut circuit: u32 = 0;
            while let Ok((client, _)) = listener.accept().await {
                circuit += 1;
                let tor = serving.clone();
                tokio::spawn(async move { tor.serve(client, circuit).await });
            }
        });
        tor
    }

    pub fn address(&self) -> SocketAddr {
        self.address.lock().unwrap().unwrap()
    }

    /// Wait until someone has asked for `onion` and found it offline.
    pub async fn missed(&self, onion: &str) {
        assert!(super::common::until(|| self.missed.lock().unwrap().iter().any(|n| n == onion)).await, "nobody dialed {onion}");
    }

    pub fn publish(&self, onion: &str, port: u16) {
        self.onions.lock().unwrap().insert(onion.to_owned(), port);
    }

    pub fn withdraw(&self, onion: &str) {
        if let Some(port) = self.onions.lock().unwrap().remove(onion) {
            self.gone.lock().unwrap().insert(onion.to_owned(), port);
        }
    }

    /// The port a withdrawn `onion` had.
    pub fn withdrawn(&self, onion: &str) -> u16 {
        self.gone.lock().unwrap()[onion]
    }

    fn port_of(&self, onion: &str) -> Option<u16> {
        let known = self.onions.lock().unwrap().get(onion).copied();
        known.or_else(|| std::fs::read_to_string(self.folder.lock().unwrap().as_ref()?.join(onion)).ok()?.trim().parse().ok())
    }

    /// Drop every connection to `onion` (it stays published).
    pub fn cut(&self, onion: &str) {
        for task in self.open.lock().unwrap().remove(onion).unwrap_or_default() {
            task.abort();
        }
    }

    async fn serve(&self, mut client: TcpStream, circuit: u32) {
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
        let Some(inbox) = self.port_of(&name) else {
            self.missed.lock().unwrap().push(name);
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await; // host unreachable
            return;
        };
        let Ok(mut relay) = TcpStream::connect(("127.0.0.1", inbox)).await else { return };
        let header =
            format!("PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 7878\r\n", circuit >> 16, circuit & 0xffff, circuit & 0xffff);
        relay.write_all(header.as_bytes()).await.unwrap();
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
        let carrying = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
        });
        self.open.lock().unwrap().entry(name).or_default().push(carrying.abort_handle());
    }
}

/// A valid v3 onion address for a test name.
pub fn onion(name: &str) -> String {
    format!("{name:a<54}id.onion")
}
