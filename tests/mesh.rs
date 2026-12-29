// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Relay-free mode: each person's inbox, friends linked through Tor.
//!
//! A stand-in Tor knows several onion addresses: each leads to that person's
//! inbox, with Tor's PROXY header, as the real Tor does. Taking an address
//! away is that person going offline; cutting it drops the links through it.

mod common;
#[path = "common/fake_tor.rs"]
mod fake_tor;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chatty::client::{Client, Contacts, Options, Security, Target};
use chatty::crypto::{Clock, Helper, Identity, PublicIdentity, Signer};
use chatty::files::{FileInbox, InboxLimits, OutgoingFile, MAX_FILE_SIZE};
use chatty::keystore::Relay;
use chatty::logging;
use chatty::mesh::{Inbox, Mesh, MeshConfig, Timing};
use chatty::server::{Limits, RelayConfig};
use chatty::tls::{certificate_fingerprint, ensure_certificate, server_config};
use common::*;
use fake_tor::{onion, FakeTor};

/// One person's contacts and their inboxes, changeable while they chat.
#[derive(Default)]
struct Book {
    keys: Mutex<HashMap<String, PublicIdentity>>,
    inboxes: Mutex<BTreeMap<String, Relay>>,
    groups: Mutex<HashMap<String, Vec<String>>>,
    /// This person's own inbox turns them away.
    locked_out: AtomicBool,
}

impl Contacts for Book {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        self.keys.lock().unwrap().get(name).copied()
    }
    fn group(&self, name: &str) -> Vec<String> {
        self.groups.lock().unwrap().get(name).cloned().unwrap_or_default()
    }
}

/// Who may log in to an inbox: its owner and their contacts.
struct Members {
    me: (String, PublicIdentity),
    book: Arc<Book>,
}

impl Contacts for Members {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        if name == self.me.0 {
            (!self.book.locked_out.load(Ordering::Relaxed)).then_some(self.me.1)
        } else {
            self.book.get(name)
        }
    }
}

struct Inboxes(Arc<Book>);

impl chatty::mesh::Inboxes for Inboxes {
    fn all(&self) -> BTreeMap<String, Relay> {
        self.0.inboxes.lock().unwrap().clone()
    }
}

struct Person {
    name: String,
    identity: Arc<Signer>,
    book: Arc<Book>,
    own: Relay,
    tls: Arc<rustls::ServerConfig>,
    recorder: Arc<Recorder>,
    mesh: Option<Mesh>,
    /// `Timing::first`: none, so that it is known who dials whom
    first: Vec<Duration>,
    /// `Timing::lasted`: none, so that any link counts as one that lasted
    lasted: Duration,
    options: Options,
    clock: Clock,
    /// How long before each try to log in to your own inbox again.
    returns: Vec<Duration>,
    /// Your inbox and connections are run as in the program: by another part of Chatty (on Linux a thread here, on Windows a
    /// process with all its limits).
    #[cfg(any(target_os = "linux", windows))]
    apart: bool,
    /// The part that handles their files, then.
    #[cfg(any(target_os = "linux", windows))]
    handles: Mutex<Option<Arc<chatty::parts::files::Files>>>,
    /// Its certificate and key, as files.
    #[cfg(any(target_os = "linux", windows))]
    pem: [std::path::PathBuf; 2],
    _dir: tempfile::TempDir,
}

impl Person {
    fn new(name: &str) -> Person {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = ensure_certificate(dir.path(), &onion(name)).unwrap();
        let own = Relay::new(&onion(name), 7878, Some(certificate_fingerprint(&cert).unwrap())).unwrap();
        Person {
            name: name.into(),
            identity: Arc::new(Signer::generate()),
            book: Arc::default(),
            own,
            tls: server_config(&cert, &key).unwrap(),
            recorder: Arc::default(),
            mesh: None,
            first: vec![],
            lasted: Duration::ZERO,
            options: fast(),
            clock: SystemTime::now,
            returns: Timing::default().returns,
            #[cfg(any(target_os = "linux", windows))]
            apart: false,
            #[cfg(any(target_os = "linux", windows))]
            handles: Mutex::default(),
            #[cfg(any(target_os = "linux", windows))]
            pem: [cert, key],
            _dir: dir,
        }
    }

    /// Each link saves files in this person's downloads folder.
    fn files(&self) -> chatty::mesh::FileInboxes {
        let (folder, listener) = (self._dir.path().join("downloads"), self.recorder.clone());
        std::fs::create_dir_all(&folder).unwrap();
        #[cfg(any(target_os = "linux", windows))]
        if let Some(files) = self.handles.lock().unwrap().clone() {
            return Arc::new(move || Some(FileInbox::saving(files.clone(), listener.clone(), InboxLimits::default())));
        }
        Arc::new(move || Some(FileInbox::new(&folder, listener.clone(), InboxLimits::default())))
    }

    fn key(&self) -> PublicIdentity {
        *self.identity.public()
    }

    /// Add `other` (their key and inbox), as `chatty add` with their code does.
    fn add(&self, other: &Person) {
        self.add_as(&other.name, other.key(), other.own.clone());
    }

    fn add_as(&self, name: &str, key: PublicIdentity, inbox: Relay) {
        self.book.keys.lock().unwrap().insert(name.into(), key);
        self.book.inboxes.lock().unwrap().insert(name.into(), inbox);
    }

    fn remove(&self, name: &str) {
        self.book.keys.lock().unwrap().remove(name);
        self.book.inboxes.lock().unwrap().remove(name);
    }

    async fn start(&mut self, tor: &FakeTor) {
        let mut relay = RelayConfig::new(&self.own.host, self.identity.clone(), Some(self.tls.clone()), logging::silent());
        relay.members = Some(Arc::new(Members { me: (self.name.clone(), self.key()), book: self.book.clone() }));
        relay.limits = Limits { member_recheck: Duration::from_millis(100), login_burst: 20, ..Limits::default() };
        relay.clock = self.clock;
        #[cfg(any(target_os = "linux", windows))]
        let inbox = if self.apart { self.inbox_apart().await } else { Inbox::start(relay, &self.name, 0).await.unwrap() };
        #[cfg(not(any(target_os = "linux", windows)))]
        let inbox = Inbox::start(relay, &self.name, 0).await.unwrap();
        tor.publish(&self.own.host, inbox.tor_place());
        let config = MeshConfig {
            username: self.name.clone(),
            identity: self.identity.clone(),
            contacts: self.book.clone(),
            inboxes: Arc::new(Inboxes(self.book.clone())),
            listener: self.recorder.clone(),
            files: self.files(),
            options: self.options,
            timing: Timing {
                first: self.first.clone(),
                redial: vec![Duration::from_millis(100), Duration::from_millis(300), Duration::from_millis(1000)],
                lasted: self.lasted,
                returns: self.returns.clone(),
                retire_after: Duration::from_millis(300),
                check_every: Duration::from_millis(100),
                dial_timeout: Duration::from_secs(3),
            },
            own: self.own.clone(),
            proxy: tor.address().into(),
        };
        self.mesh = Some(Mesh::start(config, inbox).await.unwrap());
    }

    #[cfg(any(target_os = "linux", windows))]
    async fn inbox_apart(&self) -> Inbox {
        use chatty::parts::{launcher, network, Over};
        let over = Over::default();
        #[cfg(windows)]
        let (to_network, launcher) = {
            let made = chatty::parts::start::make(|_| vec!["--exact", "a_part_of_chatty", "--nocapture"], false).unwrap();
            let (pids, (keeps, begun)) = (launcher::Pids::default(), made.saves);
            let serving = launcher::Serving::start(made.to_key_holder, made.to_network, Some(made.to_files), pids).unwrap();
            serving.save(keeps, begun).unwrap();
            let (others, _) = made.key_holder.others().unwrap();
            // (they end with their links)
            std::mem::forget(made.workers);
            let (launcher, home) = (others.launcher, self._dir.path());
            let start = chatty::parts::files::Files::start;
            let handles = start(others.files, launcher.clone(), home, &home.join("downloads"), over.clone()).unwrap();
            *self.handles.lock().unwrap() = Some(Arc::new(handles));
            (others.network, launcher)
        };
        #[cfg(not(windows))]
        let (to_network, launcher) = {
            use chatty::parts::{channel::pair, files};
            let (launcher_to_us, to_launcher) = launcher::lanes().unwrap();
            let (launcher_to_network, network_to_launcher) = pair().unwrap();
            let (to_network, network_to_us) = pair().unwrap();
            std::thread::spawn(move || network::run(network_to_us, network_to_launcher).unwrap());
            let (launcher_to_files, files_to_launcher) = pair().unwrap();
            let [(a, x), (b, y), (c, z)] = std::array::from_fn(|_| pair().unwrap());
            std::thread::spawn(move || {
                let folder = files::begin(&x, |_| Ok(())).unwrap().unwrap();
                files::run([x, y, z], files_to_launcher, folder, None).unwrap();
            });
            launcher::Serving::start(launcher_to_us, launcher_to_network, Some(launcher_to_files), launcher::Pids::default()).unwrap();
            let (launcher, home) = (Arc::new(launcher::Launcher::new(to_launcher).unwrap()), self._dir.path());
            let handles = files::Files::start([a, b, c], launcher.clone(), home, &home.join("downloads"), over.clone()).unwrap();
            *self.handles.lock().unwrap() = Some(Arc::new(handles));
            (to_network, launcher)
        };
        let inbox = network::Inbox {
            host: self.own.host.clone(),
            username: self.name.clone(),
            certificate: std::fs::read(&self.pem[0]).unwrap(),
            key: std::fs::read(&self.pem[1]).unwrap().into(),
            identity: self.identity.clone(),
            members: Arc::new(Members { me: (self.name.clone(), self.key()), book: self.book.clone() }),
            log: logging::silent(),
        };
        network::Network::start(to_network, launcher, inbox, None, over).await.unwrap()
    }

    /// A file as the chat sends it.
    #[cfg(any(target_os = "linux", windows))]
    fn to_send(&self, path: &std::path::Path) -> OutgoingFile {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(files) = &*self.handles.lock().unwrap() {
            return chatty::files::Prepares::for_sending(&**files, path, MAX_FILE_SIZE, true).unwrap();
        }
        OutgoingFile::for_sending(path, MAX_FILE_SIZE, true).unwrap()
    }

    async fn stop(&mut self, tor: &FakeTor) {
        tor.withdraw(&self.own.host);
        if let Some(mesh) = self.mesh.take() {
            mesh.close().await;
        }
    }

    fn mesh(&self) -> &Mesh {
        self.mesh.as_ref().expect("started")
    }

    fn linked(&self) -> BTreeSet<String> {
        self.mesh().linked()
    }

    async fn linked_with(&self, names: &[&str]) {
        let wanted: BTreeSet<String> = names.iter().map(|n| n.to_string()).collect();
        assert!(until(|| self.linked() == wanted).await, "{} is linked with {:?}, not {wanted:?}", self.name, self.linked());
    }

    async fn say(&self, to: &str, text: &str) {
        self.mesh().send(&direct(to), text).await.unwrap();
    }
}

fn friends(people: &[&Person]) {
    for a in people {
        for b in people {
            if a.name != b.name {
                a.add(b);
            }
        }
    }
}

#[test]
fn the_one_who_comes_online_dials_and_both_chat() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await;
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        // alice found bob offline; bob, coming online, dialed her
        assert_eq!((alice.mesh().dialed(), bob.mesh().dialed()), (BTreeSet::new(), BTreeSet::from(["alice".to_string()])));

        bob.say("alice", "hi alice").await;
        assert_eq!(alice.recorder.next_text().await, "hi alice");
        alice.say("bob", "hi bob").await;
        assert_eq!(bob.recorder.next_text().await, "hi bob");
        // only onion names went to Tor: nothing was looked up here
        assert!(tor.asked.lock().unwrap().iter().all(|n| n.ends_with(".onion")));

        // bob leaves: alice sees it; he comes back and is linked again
        bob.stop(&tor).await;
        alice.linked_with(&[]).await;
        bob.start(&tor).await;
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await; // she can see his link before he does; until then he cannot write
        bob.say("alice", "back").await;
        assert_eq!(alice.recorder.next_text().await, "back");
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn starting_at_once_leaves_one_link_at_the_lower_keys_inbox_and_loses_nothing() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        // Both are online before either dials, and neither dial arrives before the other is made:
        // whoever saw the friend arrive first would not dial at all, and there would be one link.
        tor.together.store(2, Ordering::Relaxed);
        let (a, b) = (Inbox::start(config(&alice), "alice", 0).await.unwrap(), Inbox::start(config(&bob), "bob", 0).await.unwrap());
        tor.publish(&alice.own.host, a.tor_place());
        tor.publish(&bob.own.host, b.tor_place());
        let (ma, mb) = tokio::join!(Mesh::start(mesh_config(&alice, &tor), a), Mesh::start(mesh_config(&bob, &tor), b));
        (alice.mesh, bob.mesh) = (Some(ma.unwrap()), Some(mb.unwrap()));
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        // both dials got through: there were two links
        let both = BTreeSet::from([alice.own.host.clone(), bob.own.host.clone()]);
        let connected = || tor.open.lock().unwrap().keys().cloned().collect::<BTreeSet<String>>();
        assert!(until(|| connected() == both).await, "connected to {:?} only", connected());
        // messages right away, while both links may still be up
        alice.say("bob", "one").await;
        bob.say("alice", "two").await;
        assert_eq!(bob.recorder.next_text().await, "one");
        assert_eq!(alice.recorder.next_text().await, "two");

        let (lower, higher) = if alice.key().raw() < bob.key().raw() { (&alice, &bob) } else { (&bob, &alice) };
        assert!(until(|| lower.mesh().dialed().is_empty()).await, "the lower key closes the link it dialed");
        let stays = BTreeSet::from([lower.name.clone()]);
        assert!(until(|| higher.mesh().dialed() == stays).await, "the higher key's link stays");
        tokio::time::sleep(Duration::from_millis(600)).await; // the closed link's grace period is over
        assert_eq!((lower.mesh().dialed(), higher.mesh().dialed()), (BTreeSet::new(), stays), "one link is left");
        lower.say(&higher.name, "three").await;
        higher.say(&lower.name, "four").await;
        assert_eq!(higher.recorder.next_text().await, "three");
        assert_eq!(lower.recorder.next_text().await, "four");
        for person in [&alice, &bob] {
            assert!(person.recorder.accounting().is_empty(), "nothing lost: {:?}", person.recorder.accounting());
        }
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

fn config(person: &Person) -> RelayConfig {
    let mut relay = RelayConfig::new(&person.own.host, person.identity.clone(), Some(person.tls.clone()), logging::silent());
    relay.members = Some(Arc::new(Members { me: (person.name.clone(), person.key()), book: person.book.clone() }));
    relay
}

fn mesh_config(person: &Person, tor: &FakeTor) -> MeshConfig {
    MeshConfig {
        username: person.name.clone(),
        identity: person.identity.clone(),
        contacts: person.book.clone(),
        inboxes: Arc::new(Inboxes(person.book.clone())),
        listener: person.recorder.clone(),
        files: Arc::new(|| None),
        options: fast(),
        timing: Timing {
            first: vec![],
            retire_after: Duration::from_millis(300),
            check_every: Duration::from_millis(100),
            ..Timing::default()
        },
        own: person.own.clone(),
        proxy: tor.address().into(),
    }
}

#[test]
fn a_dropped_link_is_dialed_again_by_the_one_who_dialed_it() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await;
        bob.linked_with(&["alice"]).await;
        assert_eq!(bob.mesh().dialed(), BTreeSet::from(["alice".to_string()]));
        let dials = tor.asked.lock().unwrap().iter().filter(|n| **n == alice.own.host).count();
        tor.cut(&alice.own.host);
        // bob dialed: bob dials again, and they chat as before
        assert!(until(|| tor.asked.lock().unwrap().iter().filter(|n| **n == alice.own.host).count() > dials).await);
        bob.linked_with(&["alice"]).await;
        alice.linked_with(&["bob"]).await;
        bob.say("alice", "still here").await;
        assert_eq!(alice.recorder.next_text().await, "still here");
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_friend_who_answers_and_hangs_up_is_not_dialed_without_end() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.lasted = Duration::from_secs(600); // no link of this test lasts
        bob.start(&tor).await;
        let dials = || tor.asked.lock().unwrap().iter().filter(|n| **n == alice.own.host).count();
        // three waits after a drop: three more dials, each after a longer wait, and no fourth
        for drops in 1..=4 {
            bob.linked_with(&["alice"]).await;
            assert_eq!(dials(), drops);
            tor.cut(&alice.own.host);
            bob.linked_with(&[]).await;
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(dials(), 4);
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_friend_who_drops_in_between_is_not_dialed_without_end_either() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        while bob.key().raw() < alice.key().raw() {
            bob.identity = Arc::new(Signer::generate()); // else he closes his link once she is there
        }
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.lasted = Duration::from_secs(600); // no link of this test lasts, and no visit
        bob.start(&tor).await;
        let dials = || tor.asked.lock().unwrap().iter().filter(|n| **n == alice.own.host).count();
        let mut target = Target::new(&bob.own.host, bob.own.port, Security::Pinned(bob.own.fingerprint.unwrap()), bob.key());
        target.proxy = Some(tor.address().into());
        for drops in 1..=4 {
            bob.linked_with(&["alice"]).await;
            assert_eq!(dials(), drops);
            let visit = Client::connect("alice", alice.identity.clone(), alice.book.clone(), alice.recorder.clone(), None, fast(), &target);
            visit.await.unwrap().close().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            tor.cut(&alice.own.host);
            bob.linked_with(&[]).await;
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(dials(), 4);
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_group_message_goes_to_each_member_over_their_own_link() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob, mut carol) = (Person::new("alice"), Person::new("bob"), Person::new("carol"));
        friends(&[&alice, &bob, &carol]);
        bob.start(&tor).await;
        tor.missed(&carol.own.host).await;
        carol.start(&tor).await;
        bob.linked_with(&["carol"]).await;
        alice.start(&tor).await; // dials both: two links of her own
        alice.linked_with(&["bob", "carol"]).await;
        assert!(until(|| alice.mesh().dialed().len() == 2).await);
        alice.mesh().send(&group("friends", &["bob", "carol"]), "to you both").await.unwrap();
        for member in [&bob, &carol] {
            assert_eq!(member.recorder.next_message().await, ("alice".into(), "to you both".into(), Some("friends".into())));
        }
        // a file too: over both links at once
        let path = alice._dir.path().join("notes.txt");
        std::fs::write(&path, vec![b'x'; 5_000]).unwrap();
        let file = OutgoingFile::open(&path, MAX_FILE_SIZE).unwrap();
        let parts = Arc::new(Mutex::new(0));
        let counted = parts.clone();
        let progress = Box::new(move |_: &chatty::files::FilePart| *counted.lock().unwrap() += 1);
        alice.mesh().send_file(&group("friends", &["bob", "carol"]), &file, progress).await.unwrap();
        for member in [&bob, &carol] {
            assert!(until(|| !member.recorder.files.lock().unwrap().is_empty()).await, "{:?}", member.recorder.notices());
            let (sender, name, size, path, group) = member.recorder.files.lock().unwrap()[0].clone();
            assert_eq!((sender.as_str(), name.as_str(), size, group.as_deref()), ("alice", "notes.txt", 5_000, Some("friends")));
            assert_eq!(std::fs::read(path).unwrap(), vec![b'x'; 5_000]);
        }
        // progress is told once per part, not once per link
        assert_eq!(*parts.lock().unwrap(), file.parts().unwrap().count());
        // and back, each over theirs
        bob.say("alice", "from bob").await;
        carol.say("alice", "from carol").await;
        let mut got = BTreeSet::new();
        got.insert(alice.recorder.next_message().await.1);
        got.insert(alice.recorder.next_message().await.1);
        assert_eq!(got, BTreeSet::from(["from bob".to_string(), "from carol".to_string()]));
        for person in [&mut alice, &mut bob, &mut carol] {
            person.stop(&tor).await;
        }
    });
}

#[test]
fn a_removed_contact_is_unlinked_on_both_sides_and_not_let_back_in() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await;
        bob.linked_with(&["alice"]).await;
        // alice removes bob: her inbox puts him out, and he is not let back in
        alice.remove("bob");
        alice.linked_with(&[]).await;
        bob.linked_with(&[]).await;
        bob.recorder.wait_for_notice(&["alice's inbox did not let you in"]).await;
        // the other way: bob removes alice, and closes the link he dialed
        alice.add(&bob);
        bob.stop(&tor).await;
        bob.start(&tor).await;
        bob.linked_with(&["alice"]).await;
        bob.remove("alice");
        bob.linked_with(&[]).await;
        assert!(until(|| bob.mesh().dialed().is_empty()).await);
        alice.linked_with(&[]).await;
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_forged_inbox_address_gets_nothing_and_never_wins_over_the_real_friend() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob, mut mallory) = (Person::new("alice"), Person::new("bob"), Person::new("mallory"));
        // bob's key is the higher: the one-link rule alone would keep the link he dialed
        while bob.key().raw() < alice.key().raw() {
            bob.identity = Arc::new(Signer::generate());
        }
        alice.add(&bob);
        // bob has alice's real key, but mallory's inbox for her (a forged invite)
        bob.add_as("alice", alice.key(), mallory.own.clone());
        mallory.add_as("bob", bob.key(), bob.own.clone()); // mallory lets bob in
        mallory.start(&tor).await;
        bob.start(&tor).await;
        bob.recorder.wait_for_notice(&["WARNING", "alice", "was not told who you are"]).await;
        let _ = bob.mesh().send(&direct("alice"), "secret").await;
        // nothing reached anyone, and mallory does not learn that bob came: there is not even a link
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(mallory.recorder.no_messages() && mallory.linked().is_empty() && bob.mesh().dialed().is_empty());

        // the real alice comes online and dials bob: she is at his inbox, which
        // beats the link he dialed, whatever the keys
        alice.start(&tor).await;
        assert!(until(|| bob.mesh().linked().contains("alice") && alice.linked().contains("bob")).await);
        assert!(until(|| tor.asked.lock().unwrap().contains(&bob.own.host)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        bob.say("alice", "hello, the real alice").await;
        assert_eq!(alice.recorder.next_text().await, "hello, the real alice");
        assert!(alice.recorder.no_messages(), "the first message never reached her");
        for person in [&mut alice, &mut bob, &mut mallory] {
            person.stop(&tor).await;
        }
    });
}

#[test]
fn a_first_dial_that_fails_is_tried_again_until_the_friend_can_be_reached() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.first = vec![Duration::from_millis(50); 100];
        // both run, but Tor has published neither inbox yet: both dial too early
        bob.start(&tor).await;
        tor.withdraw(&bob.own.host);
        tor.missed(&alice.own.host).await; // bob's only try
        alice.start(&tor).await;
        tor.withdraw(&alice.own.host);
        tor.missed(&bob.own.host).await;
        let port = tor.withdrawn(&bob.own.host);
        tor.publish(&bob.own.host, &port);
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        alice.say("bob", "found you").await;
        assert_eq!(bob.recorder.next_text().await, "found you");
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn after_your_tor_started_again_you_look_for_your_friends_yourself() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await; // her only try
        bob.start(&tor).await; // so bob dialed alice, and would dial again
        alice.linked_with(&["bob"]).await;
        // Her Tor ends: his link with it, and what his Tor knows of her inbox leads nowhere now.
        tor.withdraw(&alice.own.host);
        tor.cut(&alice.own.host);
        alice.linked_with(&[]).await;
        assert!(alice.mesh().dialed().is_empty());
        alice.mesh().look_again();
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        assert_eq!(alice.mesh().dialed(), ["bob".to_owned()].into());
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_friend_let_in_later_gets_in_without_starting_again() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        bob.add(&alice);
        bob.first = vec![Duration::from_millis(50); 100];
        alice.start(&tor).await;
        bob.start(&tor).await;
        bob.recorder.wait_for_notice(&["alice's inbox did not let you in"]).await;
        alice.book.keys.lock().unwrap().insert("bob".into(), bob.key()); // no inbox known
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        assert!(alice.mesh().dialed().is_empty());
        alice.say("bob", "welcome").await;
        assert_eq!(bob.recorder.next_text().await, "welcome");
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn a_friend_who_is_back_in_your_list_is_dialed_again() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await; // so bob dialed alice
        bob.linked_with(&["alice"]).await;
        // His list cannot be trusted for a moment, so it counts as empty.
        let saved = std::mem::take(&mut *bob.book.inboxes.lock().unwrap());
        bob.linked_with(&[]).await;
        *bob.book.inboxes.lock().unwrap() = saved;
        bob.linked_with(&["alice"]).await;
        // The same when you remove a friend and add them again.
        bob.remove("alice");
        bob.linked_with(&[]).await;
        bob.add(&alice);
        bob.linked_with(&["alice"]).await;
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn an_inbox_that_is_your_own_or_two_friends_is_never_dialed() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        let (carol, dave) = (Person::new("carol"), Person::new("dave"));
        friends(&[&alice, &bob]);
        alice.add_as("mallory", *Signer::generate().public(), alice.own.clone());
        alice.add_as("carol", carol.key(), carol.own.clone());
        alice.add_as("dave", dave.key(), carol.own.clone());
        bob.start(&tor).await;
        alice.start(&tor).await;
        alice.linked_with(&["bob"]).await;
        tokio::time::sleep(Duration::from_millis(500)).await; // several checks of the list later
        let asked = tor.asked.lock().unwrap().iter().filter(|n| **n == carol.own.host).count();
        assert_eq!((alice.mesh().is_closed(), asked), (false, 0));
        assert!(alice.mesh().dialed().iter().all(|name| name == "bob"));
        alice.say("bob", "still here").await;
        assert_eq!(bob.recorder.next_text().await, "still here");
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn after_your_own_login_drops_friends_are_still_heard() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await; // so bob is at alice's inbox
        bob.linked_with(&["alice"]).await;
        bob.say("alice", "one").await;
        assert_eq!(alice.recorder.next_text().await, "one");
        assert!(until(|| bob.recorder.accounting().is_empty()).await);

        // her inbox puts her out for a moment, not bob
        alice.book.locked_out.store(true, Ordering::Relaxed);
        alice.recorder.wait_for_notice(&["disconnected"]).await;
        alice.book.locked_out.store(false, Ordering::Relaxed);
        alice.recorder.wait_for_notice(&["connected to your inbox again"]).await;
        tokio::time::sleep(Duration::from_millis(500)).await; // the handshake
        bob.say("alice", "two").await;
        assert_eq!(alice.recorder.next_text().await, "two");
        alice.say("bob", "three").await;
        assert_eq!(bob.recorder.next_text().await, "three");
        for person in [&alice, &bob] {
            assert!(person.recorder.accounting().is_empty(), "nothing lost: {:?}", person.recorder.accounting());
            assert!(!person.recorder.has_notice(&["could not decrypt"]), "{:?}", person.recorder.notices());
        }
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

#[test]
fn what_a_link_closed_by_chatty_leaves_unconfirmed_is_told() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
        friends(&[&alice, &bob]);
        // alice confirms late, and bob would wait long for it
        alice.options.ack_delay = Duration::from_secs(60);
        bob.options.confirm_timeout = Duration::from_secs(600);
        alice.start(&tor).await;
        tor.missed(&bob.own.host).await;
        bob.start(&tor).await;
        assert!(until(|| bob.mesh().dialed().contains("alice")).await);
        bob.say("alice", "are you there?").await;
        assert_eq!(alice.recorder.next_text().await, "are you there?");
        assert!(bob.recorder.accounting().is_empty());
        // bob gets another address for her: Chatty closes the link to the old one
        bob.add_as("alice", alice.key(), Person::new("carol").own);
        assert!(until(|| bob.recorder.has_notice(&["alice", "not confirmed"])).await, "{:?}", bob.recorder.notices());
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

/// Bob is at alice's inbox, or she at his, and so on: the check does not depend on the way each copy went.
#[test]
fn friends_in_a_group_compare_what_they_got_whatever_link_it_came_by() {
    run(async {
        let tor = FakeTor::start().await;
        let mut people = ["alice", "bob", "carol"].map(Person::new);
        friends(&people.iter().collect::<Vec<_>>());
        let grace = Duration::from_millis(1000);
        for at in 0..people.len() {
            let others = people.iter().filter(|p| p.name != people[at].name).map(|p| p.name.clone()).collect();
            people[at].book.groups.lock().unwrap().insert("friends".into(), others);
            // (a busy computer may be slow to confirm, which is not what this is about)
            let confirm_timeout = Duration::from_secs(30);
            people[at].options = Options { check_delay: Duration::from_millis(100), check_grace: grace, confirm_timeout, ..fast() };
            // Everyone dials only those before them in the list.
            for later in ["alice", "bob", "carol"].into_iter().skip(at + 1) {
                people[at].book.inboxes.lock().unwrap().remove(later);
            }
            people[at].start(&tor).await;
        }
        let [alice, bob, carol] = &people;
        for (person, others) in [(alice, ["bob", "carol"]), (bob, ["alice", "carol"]), (carol, ["alice", "bob"])] {
            person.linked_with(&others).await;
        }
        for (from, to) in [(alice, bob), (alice, carol), (bob, carol)] {
            from.say(&to.name, "hi").await;
            assert_eq!(to.recorder.next_text().await, "hi");
        }
        assert_eq!((bob.mesh().dialed().len(), carol.mesh().dialed().len()), (1, 2));
        tokio::time::sleep(grace + Duration::from_millis(300)).await;

        // Bob's copies go two ways: over the link he dialed, and through his own inbox.
        let file = bob._dir.path().join("photo.bin");
        std::fs::write(&file, vec![7; 300_000]).unwrap();
        let everyone = group("friends", &["alice", "carol"]);
        bob.mesh().send(&everyone, "for all").await.unwrap();
        bob.mesh().send_file(&everyone, &OutgoingFile::open(&file, MAX_FILE_SIZE).unwrap(), Box::new(|_| {})).await.unwrap();
        for person in [alice, carol] {
            assert_eq!(person.recorder.next_text().await, "for all");
            assert!(until(|| person.recorder.files.lock().unwrap().len() == 1).await);
        }
        tokio::time::sleep(3 * grace).await;
        for person in &people {
            assert!(person.recorder.notices().is_empty(), "{}: {:?}", person.name, person.recorder.notices());
        }
        // Without carol, on purpose or by mistake.
        bob.mesh().send(&group("friends", &["alice"]), "not for carol").await.unwrap();
        carol.recorder.wait_for_notice(&["alice says bob", "friends", "did not reach you"]).await;
        for person in &mut people {
            person.stop(&tor).await;
        }
    });
}

/// This test program as a part of one of the tests below, which starts it so.
#[cfg(windows)]
#[test]
fn a_part_of_chatty() {
    if std::env::var_os("CHATTY_PART").is_some() {
        std::process::exit(chatty::starter::run(&[]).unwrap());
    }
}

/// Two friends, linked: with `apart`, another part of Chatty runs their connections.
#[cfg(any(target_os = "linux", windows))]
async fn two_linked(tor: &FakeTor, apart: bool, options: Options) -> (Person, Person) {
    let (mut alice, mut bob) = (Person::new("alice"), Person::new("bob"));
    friends(&[&alice, &bob]);
    for person in [&mut alice, &mut bob] {
        (person.apart, person.options) = (apart, options);
    }
    bob.start(tor).await;
    tor.missed(&alice.own.host).await;
    alice.start(tor).await;
    alice.linked_with(&["bob"]).await;
    bob.linked_with(&["alice"]).await;
    (alice, bob)
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn friends_chat_through_parts_of_chatty_that_have_no_keys() {
    run(async {
        let tor = FakeTor::start().await;
        let (mut alice, mut bob) = two_linked(&tor, true, Options::default()).await;
        alice.say("bob", "hello").await;
        bob.say("alice", "hi").await;
        assert_eq!((bob.recorder.next_text().await, alice.recorder.next_text().await), ("hello".into(), "hi".into()));
        // A file, larger than all that waits on the way.
        let (data, path) = (vec![7u8; 3 << 20], alice._dir.path().join("a.bin"));
        std::fs::write(&path, &data).unwrap();
        let file = alice.to_send(&path);
        alice.mesh().send_file(&direct("bob"), &file, Box::new(|_| {})).await.unwrap();
        assert!(until(|| !bob.recorder.files.lock().unwrap().is_empty()).await, "{:?}", bob.recorder.notices());
        assert_eq!(std::fs::read(&bob.recorder.files.lock().unwrap()[0].3).unwrap(), data);
        // A link that drops is seen to, and made again.
        tor.cut(&bob.own.host);
        assert!(until(|| bob.linked().is_empty()).await);
        alice.linked_with(&["bob"]).await;
        bob.linked_with(&["alice"]).await;
        alice.say("bob", "again").await;
        assert_eq!(bob.recorder.next_text().await, "again");
        // Who is no friend any more is not let in.
        bob.remove("alice");
        alice.stop(&tor).await;
        assert!(until(|| bob.linked().is_empty()).await);
        alice.start(&tor).await;
        assert!(until(|| alice.recorder.notices().iter().any(|text| text.contains("did not let you in"))).await);
        assert!(bob.linked().is_empty());
        alice.stop(&tor).await;
        bob.stop(&tor).await;
    });
}

/// How fast a file goes from one friend to another, with the network code in the same part as the keys and in
/// another. Not part of the normal run:
///
///     cargo test --release --test mesh file_speed -- --ignored --nocapture
#[cfg(any(target_os = "linux", windows))]
#[test]
#[ignore]
fn file_speed_with_and_without_parts() {
    run(async {
        let size = std::env::var("CHATTY_BENCH_MB").ok().and_then(|mb| mb.parse().ok()).unwrap_or(32) << 20;
        // As fast as it goes: by default Chatty paces itself, which would hide a slower way.
        for (paced, options) in [(true, Options::default()), (false, Options { file_rate: 1e6, ..Options::default() })] {
            for apart in [false, true, false, true] {
                let tor = FakeTor::start().await;
                let (mut alice, mut bob) = two_linked(&tor, apart, options).await;
                let path = alice._dir.path().join("a.bin");
                std::fs::write(&path, vec![7u8; size]).unwrap();
                let file = alice.to_send(&path);
                let start = std::time::Instant::now();
                alice.mesh().send_file(&direct("bob"), &file, Box::new(|_| {})).await.unwrap();
                while bob.recorder.files.lock().unwrap().is_empty() {
                    assert!(start.elapsed() < Duration::from_secs(60), "{:?}", bob.recorder.notices());
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let speed = (size >> 20) as f64 / start.elapsed().as_secs_f64();
                println!("paced: {paced}, in parts: {apart}: {speed:.1} MiB/s");
                alice.stop(&tor).await;
                bob.stop(&tor).await;
            }
        }
    });
}

/// Days go by, and everyone types their passphrase once a day: nothing is lost, nobody notices, and no connection is made anew.
#[test]
fn a_chat_goes_on_over_the_end_of_every_day() {
    use std::sync::atomic::AtomicU64;
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    static NOW: AtomicU64 = AtomicU64::new(0);
    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    run(async {
        let tor = FakeTor::start().await;
        let day = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() / HOUR * HOUR;
        NOW.store(day, Ordering::SeqCst);
        let keys = [Identity::generate(), Identity::generate()];
        let mut people = [Person::new("alice"), Person::new("bob")];
        for (person, key) in people.iter_mut().zip(&keys) {
            person.identity = Arc::new(Signer::with_clock(Helper::new(key, clock()), clock));
            person.clock = clock;
            person.returns = vec![Duration::from_millis(50); 3];
            person.options.look_every = Duration::from_millis(30);
        }
        let [mut alice, mut bob] = people;
        alice.add(&bob);
        bob.add(&alice);
        bob.start(&tor).await;
        alice.start(&tor).await;
        assert!(until(|| [(&alice, "bob"), (&bob, "alice")].iter().all(|(p, f)| p.mesh().linked().contains(*f))).await);
        let mut said = 0;
        let mut talk = async |alice: &Person, bob: &Person| {
            for _ in 0..3 {
                said += 1;
                for (from, to) in [(alice, bob), (bob, alice)] {
                    from.mesh().send(&direct(&to.name), &format!("{said}")).await.unwrap();
                    assert_eq!(to.recorder.next_text().await, format!("{said}"));
                }
            }
        };
        talk(&alice, &bob).await;
        let before: Vec<Vec<String>> = [&alice, &bob].iter().map(|person| person.recorder.notices()).collect();
        // So many minutes before their key ends, each types the passphrase: hours before that, or just in time, together or not.
        let early: [[u64; 5]; 2] = [[300, 3, 8, 200, 1], [40, 90, 2, 5, 1]];
        let (mut ends, mut typed) = ([day + 25 * HOUR; 2], [0; 2]);
        while typed.iter().any(|times| *times < 5) || NOW.load(Ordering::SeqCst) < ends[0].max(ends[1]) - 20 * HOUR {
            let now = NOW.load(Ordering::SeqCst);
            for (who, person) in [&alice, &bob].into_iter().enumerate() {
                if typed[who] < 5 && now >= ends[who] - early[who][typed[who]] * MINUTE {
                    person.identity.renew(Helper::new(&keys[who], clock())).unwrap();
                    (ends[who], typed[who]) = (now / HOUR * HOUR + 25 * HOUR, typed[who] + 1);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            // For three days they talk now and then, and after that not at all.
            let end_is_near = ends.iter().any(|end| now.abs_diff(*end) <= 10 * MINUTE);
            if typed[0].min(typed[1]) < 3 && (now.is_multiple_of(2 * HOUR) || end_is_near) {
                talk(&alice, &bob).await;
            }
            // Around the ends each minute counts.
            let near = now % HOUR < 15 * MINUTE || now % HOUR >= 50 * MINUTE;
            NOW.fetch_add(if near { MINUTE } else { 5 * MINUTE }, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(if near { 20 } else { 2 })).await;
        }
        talk(&alice, &bob).await;
        for (person, before) in [&alice, &bob].iter().zip(before) {
            assert_eq!(person.recorder.notices(), before, "{}", person.name);
        }

        // Then Alice comes back hours too late. Her chat has waited for her.
        NOW.fetch_max(ends[1] - 30 * MINUTE, Ordering::SeqCst);
        bob.identity.renew(Helper::new(&keys[1], clock())).unwrap();
        NOW.fetch_max(ends[0].max(ends[1]) + 3 * HOUR, Ordering::SeqCst);
        assert!(until(|| !bob.mesh().linked().contains("alice")).await);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!alice.mesh().is_closed() && !bob.mesh().is_closed(), "{:?}", alice.recorder.notices());
        alice.identity.renew(Helper::new(&keys[0], clock())).unwrap();
        alice.mesh().look_again();
        assert!(until(|| [(&alice, "bob"), (&bob, "alice")].iter().all(|(p, f)| p.mesh().linked().contains(*f))).await);
        tokio::time::sleep(Duration::from_millis(500)).await;
        talk(&alice, &bob).await;
        alice.mesh().close().await;
        bob.mesh().close().await;
    });
}
