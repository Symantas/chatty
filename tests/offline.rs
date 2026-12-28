// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Appearing offline: no inbox on Tor, and nobody dialed until you write to them.
mod common;
#[path = "common/fake_tor.rs"]
mod fake_tor;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chatty::chats::Conversation;
use chatty::crypto::{Identity, PublicIdentity};
use chatty::keystore::Relay;
use chatty::logging;
use chatty::mesh::{Inbox, Mesh, MeshConfig, Timing};
use chatty::server::RelayConfig;
use chatty::tls::{certificate_fingerprint, ensure_certificate, server_config};
use chatty::tor::Place;
use common::*;
use fake_tor::{onion, FakeTor};

struct Person {
    name: String,
    identity: Arc<Identity>,
    contacts: Arc<Mutex<HashMap<String, PublicIdentity>>>,
    inboxes: Arc<Mutex<BTreeMap<String, Relay>>>,
    own: Relay,
    tls: Arc<rustls::ServerConfig>,
    recorder: Arc<Recorder>,
    _dir: tempfile::TempDir,
}

impl Person {
    fn new(name: &str) -> Person {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = ensure_certificate(dir.path(), &onion(name)).unwrap();
        Person {
            name: name.into(),
            identity: Arc::new(Identity::generate()),
            contacts: Arc::default(),
            inboxes: Arc::default(),
            own: Relay::new(&onion(name), 7878, Some(certificate_fingerprint(&cert).unwrap())).unwrap(),
            tls: server_config(&cert, &key).unwrap(),
            recorder: Arc::default(),
            _dir: dir,
        }
    }

    fn add(&self, other: &Person) {
        self.contacts.lock().unwrap().insert(other.name.clone(), *other.identity.public());
        self.inboxes.lock().unwrap().insert(other.name.clone(), other.own.clone());
    }

    /// Their inbox on Tor and everybody dialed, or (`hidden`) neither. Also the port Tor would lead to.
    async fn start(&self, tor: &FakeTor, hidden: bool) -> (Mesh, Place) {
        let mut members = self.contacts.lock().unwrap().clone();
        members.insert(self.name.clone(), *self.identity.public());
        let mut relay = RelayConfig::new(&self.own.host, self.identity.clone(), Some(self.tls.clone()), logging::silent());
        relay.members = Some(Arc::new(members));
        let inbox = Inbox::start(relay, &self.name, 0).await.unwrap();
        let place = inbox.tor_place().clone();
        let quick = vec![Duration::from_millis(100); 3];
        let config = MeshConfig {
            username: self.name.clone(),
            identity: self.identity.clone(),
            contacts: self.contacts.clone(),
            inboxes: self.inboxes.clone(),
            listener: self.recorder.clone(),
            files: Arc::new(|| None),
            options: fast(),
            timing: Timing {
                first: quick.clone(),
                redial: quick,
                check_every: Duration::from_millis(50),
                dial_timeout: Duration::from_secs(3),
                ..Timing::default()
            },
            own: self.own.clone(),
            proxy: tor.address().into(),
        };
        if hidden {
            return (Mesh::start_hidden(config, inbox).await.unwrap(), place);
        }
        tor.publish(&self.own.host, &place);
        (Mesh::start(config, inbox).await.unwrap(), place)
    }
}

/// Long enough for many checks and redials.
async fn a_while() {
    tokio::time::sleep(Duration::from_millis(800)).await;
}

fn dials(tor: &FakeTor, to: &Person) -> usize {
    tor.asked.lock().unwrap().iter().filter(|name| **name == to.own.host).count()
}

#[test]
fn appearing_offline_dials_nobody_until_you_write_and_then_only_them() {
    run(async {
        let tor = FakeTor::start().await;
        let (alice, bob, carol) = (Person::new("alice"), Person::new("bob"), Person::new("carol"));
        for (a, b) in [(&alice, &bob), (&alice, &carol), (&bob, &alice), (&carol, &alice)] {
            a.add(b);
        }
        let ((bobs, _), (carols, _)) = (bob.start(&tor, false).await, carol.start(&tor, false).await);
        let (alices, _) = alice.start(&tor, true).await;
        assert!(alices.is_hidden());
        a_while().await;
        assert_eq!((dials(&tor, &bob), dials(&tor, &carol)), (0, 0), "nobody was written to");
        // Her friends look for her, and she is not there.
        assert!(dials(&tor, &alice) > 0 && tor.open.lock().unwrap().is_empty());
        assert!(bobs.linked().is_empty() && carols.linked().is_empty() && alices.linked().is_empty());

        // The first message waits for the connection it needs.
        let to_bob = Conversation::Direct("bob".into());
        assert_eq!(alices.to_dial(&to_bob), ["bob"]);
        alices.send(&to_bob, "only you see me").await.unwrap();
        assert_eq!(bob.recorder.next_text().await, "only you see me");
        assert!(alices.to_dial(&to_bob).is_empty());
        assert!(until(|| bobs.linked().contains("alice")).await);
        bobs.send(&direct("alice"), "hi").await.unwrap();
        assert_eq!(alice.recorder.next_text().await, "hi");
        a_while().await;
        assert_eq!((dials(&tor, &bob), dials(&tor, &carol)), (1, 0));
        assert!(carols.linked().is_empty());

        // A link that drops is not dialed again by itself, but by the next message.
        tor.cut(&bob.own.host);
        assert!(until(|| alices.linked().is_empty()).await);
        a_while().await;
        assert_eq!(dials(&tor, &bob), 1);
        alices.send(&to_bob, "again").await.unwrap();
        assert_eq!(bob.recorder.next_text().await, "again");
        assert_eq!(dials(&tor, &bob), 2);

        // Someone who is offline: tried once, and you are told.
        tor.withdraw(&carol.own.host);
        carols.close().await;
        let _ = alices.send(&direct("carol"), "there?").await;
        assert!(until(|| alice.recorder.has_notice(&["carol", "not online"])).await, "{:?}", alice.recorder.notices());
        a_while().await;
        assert_eq!(dials(&tor, &carol), 1);
        alices.close().await;
        bobs.close().await;
    });
}

#[test]
fn a_chat_goes_offline_and_online_again() {
    run(async {
        let tor = FakeTor::start().await;
        let (alice, bob) = (Person::new("alice"), Person::new("bob"));
        alice.add(&bob);
        bob.add(&alice);
        let (alices, port) = alice.start(&tor, false).await;
        let (bobs, _) = bob.start(&tor, false).await;
        let linked = |mesh: &Mesh, name: &str| mesh.linked().contains(name);
        assert!(until(|| linked(&alices, "bob") && linked(&bobs, "alice")).await);

        alices.appear(false, None).await;
        // Her Tor ends: what came in through it is cut, and her address leads nowhere.
        tor.withdraw(&alice.own.host);
        tor.cut(&alice.own.host);
        assert!(until(|| alices.linked().is_empty() && bobs.linked().is_empty()).await);
        let before = dials(&tor, &bob);
        a_while().await;
        assert_eq!(dials(&tor, &bob), before, "nobody is dialed");
        assert!(alices.linked().is_empty() && bobs.linked().is_empty());

        // Another Tor from now on.
        let other = FakeTor::start().await;
        other.publish(&bob.own.host, &tor.onions.lock().unwrap()[&bob.own.host]);
        alices.appear(false, Some(other.address().into())).await;
        alices.send(&direct("bob"), "psst").await.unwrap();
        assert_eq!(bob.recorder.next_text().await, "psst");
        assert_eq!((dials(&tor, &bob), dials(&other, &bob)), (before, 1));
        // Offline once more: that link ends too.
        alices.appear(false, None).await;
        assert!(until(|| alices.linked().is_empty() && bobs.linked().is_empty()).await);

        tor.publish(&alice.own.host, &port);
        alices.appear(true, Some(tor.address().into())).await;
        assert!(!alices.is_hidden());
        assert!(until(|| linked(&alices, "bob") && linked(&bobs, "alice")).await, "she looks for her friends again");
        alices.close().await;
        bobs.close().await;
    });
}

/// Friends who dial each other at the same moment have two links, and one is closed a while later. Not when you go offline:
/// then it is closed at once, too.
#[test]
fn going_offline_leaves_no_second_link() {
    run(async {
        let tor = FakeTor::start().await;
        // (the lower key closes the one that it dialed)
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        if alice.identity.public().raw() > bob.identity.public().raw() {
            std::mem::swap(&mut alice.identity, &mut bob.identity);
        }
        alice.add(&bob);
        bob.add(&alice);
        tor.together.store(2, std::sync::atomic::Ordering::Relaxed);
        let (alices, _) = alice.start(&tor, false).await;
        let (bobs, _) = bob.start(&tor, false).await;
        let open = |to: &Person| tor.open.lock().unwrap().get(&to.own.host).map_or(0, Vec::len);
        assert!(until(|| open(&alice) == 1 && open(&bob) == 1).await);
        assert!(until(|| alices.linked().contains("bob") && bobs.linked().contains("alice")).await);
        a_while().await; // (both logins are done)

        tor.withdraw(&alice.own.host);
        alices.appear(false, None).await;
        tor.cut(&alice.own.host);
        let asked = std::time::Instant::now();
        assert!(until(|| alices.linked().is_empty() && bobs.linked().is_empty()).await && asked.elapsed() < Duration::from_secs(10));
        alices.close().await;
        bobs.close().await;
    });
}

#[cfg(unix)]
#[test]
fn a_tor_without_your_inbox_is_told_nothing_of_it() {
    use chatty::{tor::OnionService, tor_bundle::Program};
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("tor");
    let script = format!(
        "#!/bin/sh\necho \"$@\" > '{}/arguments'\n{SAYS_ITS_SOCKS}\n\
         echo '[notice] Bootstrapped 5% (conn): Connecting'\nexec sleep 60\n",
        dir.path().display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let find = Arc::new(move || Ok(Program { path: program.clone().into_os_string(), libraries: None, transports: None, own: false }));
    let inbox = dir.path().join("inbox");
    let secret = Arc::new(chatty::tor_auth::ClientSecret::new(|secret| *secret = [7; 32]));
    let (friends, inboxes) = ([secret.public()].into(), [format!("{}.onion", "a".repeat(56))].into());
    let access = chatty::tor_auth::Access { friends, inboxes, secret: Some(secret) };
    let tor = OnionService::unpublished_with(find, &inbox, Arc::new(move || access.clone()), logging::silent()).unwrap();
    assert_eq!(tor.address, "");
    let ours = if cfg!(target_os = "linux") { Place::Socket(inbox.join("tor/socks.sock")) } else { Place::here(9) };
    assert_eq!(tor.socks, Some(ours));
    let arguments = std::fs::read_to_string(dir.path().join("arguments")).unwrap();
    assert!(
        arguments.contains(if cfg!(target_os = "linux") { "--SocksPort unix:" } else { "--SocksPort 127.0.0.1:auto" })
            && !arguments.contains("HiddenService"),
        "{arguments}"
    );
    assert!(arguments.contains("--ClientOnionAuthDir"), "it finds your friends' inboxes: {arguments}");
    // The data folder you always have: the same entries into Tor.
    assert!(arguments.contains(inbox.join("tor").to_str().unwrap()) && !inbox.join("onion").exists());
}
