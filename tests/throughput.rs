// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How fast a file travels through a real relay with the default limits and options.
//!
//! Not part of the normal run (it takes a while):
//!
//!     cargo test --release --test throughput -- --ignored --nocapture
//!
//! `CHATTY_BENCH_MB` sets the file size (default 8), and `CHATTY_BENCH_RTT_MS`
//! a round-trip time between each client and the relay (default 0), as on the internet.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chatty::client::{Client, Options, Security, Target};
use chatty::files::{FileInbox, InboxLimits, OutgoingFile};
use chatty::server::Limits;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Forwards one direction, delivering each piece `delay` after it was read.
async fn delayed(mut from: tokio::net::tcp::OwnedReadHalf, mut to: tokio::net::tcp::OwnedWriteHalf, delay: Duration) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let writer = tokio::spawn(async move {
        while let Some((at, data)) = rx.recv().await {
            tokio::time::sleep_until(at.into()).await;
            if to.write_all(&data).await.is_err() {
                break;
            }
        }
    });
    let mut buffer = vec![0u8; 64 * 1024];
    while let Ok(n) = from.read(&mut buffer).await {
        if n == 0 || tx.send((Instant::now() + delay, buffer[..n].to_vec())).is_err() {
            break;
        }
    }
    drop(tx);
    let _ = writer.await;
}

/// A port that forwards to `port` with `rtt` added to every round trip.
async fn slow_link(port: u16, rtt: Duration) -> u16 {
    let listener = TcpListener::bind((HOST, 0)).await.unwrap();
    let local = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let relay = TcpStream::connect((HOST, port)).await.unwrap();
            let (client_read, client_write) = client.into_split();
            let (relay_read, relay_write) = relay.into_split();
            tokio::spawn(delayed(client_read, relay_write, rtt / 2));
            tokio::spawn(delayed(relay_read, client_write, rtt / 2));
        }
    });
    local
}

#[test]
#[ignore]
fn file_throughput_with_default_limits() {
    let megabytes = env("CHATTY_BENCH_MB", 8);
    let rtt = Duration::from_millis(env("CHATTY_BENCH_RTT_MS", 0));
    run(async {
        let net = Network::with_limits(&["alice", "bob"], Limits::default(), None).await;
        let port = if rtt.is_zero() { net.server.port() } else { slow_link(net.server.port(), rtt).await };
        let target = Target::new(HOST, port, Security::Plain);
        let folder = tempfile::tempdir().unwrap();
        let downloads = folder.path().join("downloads");
        let (alice_recorder, bob) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let inbox = FileInbox::new(downloads, bob.clone(), InboxLimits { keep_free: 0, max_size: u64::MAX, ..InboxLimits::default() });
        let identity = |name: &str| net.identities[name].clone();
        let alice = Client::connect(
            "alice",
            identity("alice"),
            net.everyone_but("alice"),
            alice_recorder.clone(),
            None,
            Options::default(),
            &target,
        )
        .await
        .unwrap();
        let bob_client =
            Client::connect("bob", identity("bob"), net.everyone_but("bob"), bob.clone(), Some(inbox), Options::default(), &target)
                .await
                .unwrap();
        let size = megabytes << 20;
        let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        let source = folder.path().join("big.bin");
        std::fs::write(&source, &data).unwrap();
        let file = OutgoingFile::open(&source, u64::MAX).unwrap();
        let start = Instant::now();
        alice.send_file(&direct("bob"), file.parts().unwrap(), |_| {}).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(600);
        while bob.files.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "{:?}", bob.notices());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let seconds = start.elapsed().as_secs_f64();
        let path = bob.files.lock().unwrap()[0].3.clone();
        assert_eq!(std::fs::read(path).unwrap(), data);
        println!(
            "{megabytes} MiB, round trip {} ms: {seconds:.2} s, {:.2} MiB/s; notices: {:?} {:?}",
            rtt.as_millis(),
            megabytes as f64 / seconds,
            alice_recorder.notices(),
            bob.notices()
        );
        alice.close().await;
        bob_client.close().await;
        net.close().await;
    });
}
