// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A login and a session last no longer than the helper keys that opened them: whoever stole one gains nothing by
//! keeping a connection open, however quiet it is. (That an honest chat goes on is in `mesh.rs`.)

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chatty::client::{Client, Options, Security, Target};
use chatty::crypto::{Clock, Helper, Identity, PublicIdentity, Signer};
use chatty::server::{Limits, RelayConfig, RelayServer};
use common::*;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

/// When a helper key made now runs out.
fn end() -> u64 {
    // (the same for a whole run, also over a full hour)
    static NOW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    start_of(*NOW.get_or_init(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())) + 25 * HOUR
}

fn start_of(now: u64) -> u64 {
    now / HOUR * HOUR
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The clock of whoever stole a key: it stands still, so that their Chatty never thinks that anything has run out.
fn stands_still() -> SystemTime {
    at(end() - 25 * HOUR)
}

struct Person {
    identity: Identity,
    signer: Arc<Signer>,
}

impl Person {
    fn new(clock: Clock) -> Person {
        let identity = Identity::generate();
        let signer = Arc::new(Signer::with_clock(Helper::new(&identity, stands_still()), clock));
        Person { identity, signer }
    }

    fn unlock(&self) {
        self.signer.renew(Helper::new(&self.identity, self.signer.now())).unwrap();
    }
}

fn options() -> Options {
    Options { look_every: Duration::from_millis(30), ..fast() }
}

async fn relay_of(owner: &Person, clock: Clock) -> (RelayServer, Target) {
    let mut config = RelayConfig::new(HOST, owner.signer.clone(), None, chatty::logging::silent());
    config.limits = Limits { member_recheck: Duration::from_millis(30), ..Limits::default() };
    config.clock = clock;
    let relay = RelayServer::start(config, HOST, 0).await.unwrap();
    let target = Target::new(HOST, relay.port(), Security::Plain, *owner.signer.public());
    (relay, target)
}

async fn join(name: &str, who: &Person, friend: (&str, &Person), target: &Target) -> (Client, Arc<Recorder>) {
    let contacts: HashMap<String, PublicIdentity> = HashMap::from([(friend.0.to_owned(), *friend.1.signer.public())]);
    let recorder = Arc::new(Recorder::default());
    let contacts = Arc::new(Mutex::new(contacts));
    let client = Client::connect(name, who.signer.clone(), contacts, recorder.clone(), None, options(), target).await.unwrap();
    (client, recorder)
}

/// Long enough for everyone to have looked at the clock a few times.
async fn a_while() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

#[test]
fn a_visitor_whose_helper_key_ran_out_is_disconnected() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    NOW.store(end() - 25 * HOUR, Ordering::SeqCst);
    run(async {
        // Bob's inbox, with someone who has Alice's helper key.
        let (bob, thief) = (Person::new(clock), Person::new(stands_still));
        let (_relay, target) = relay_of(&bob, clock).await;
        let (home, heard) = join("bob", &bob, ("alice", &thief), &target).await;
        let (line, _) = join("alice", &thief, ("bob", &bob), &target).await;
        line.send(&direct("bob"), "in her name").await.unwrap();
        assert_eq!(heard.next_text().await, "in her name");
        NOW.store(end() - 5 * MINUTE, Ordering::SeqCst);
        bob.unlock();
        a_while().await;
        assert!(!line.is_closed(), "her day is not over");
        // Nothing is said on the line meanwhile. A new key takes over at the end of the old one, so there is a little time.
        NOW.store(end() + 9 * MINUTE, Ordering::SeqCst);
        a_while().await;
        assert!(!line.is_closed());
        NOW.store(end() + 10 * MINUTE, Ordering::SeqCst);
        assert!(until(|| line.is_closed()).await, "two days later it was still open");
        assert!(line.send(&direct("bob"), "too late").await.is_err());
        assert!(!home.is_closed(), "Bob's own login went on: {:?}", heard.notices());
        assert!(heard.no_messages());
    });
}

#[test]
fn an_inbox_whose_owner_s_helper_key_ran_out_is_left() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    NOW.store(end() - 25 * HOUR, Ordering::SeqCst);
    run(async {
        // Someone who has Bob's helper key runs an inbox in his place.
        let (alice, thief) = (Person::new(clock), Person::new(stands_still));
        let (_relay, target) = relay_of(&thief, stands_still).await;
        let (line, _) = join("alice", &alice, ("bob", &thief), &target).await;
        NOW.store(end() - 5 * MINUTE, Ordering::SeqCst);
        alice.unlock();
        a_while().await;
        assert!(!line.is_closed());
        NOW.store(end() + 10 * MINUTE, Ordering::SeqCst);
        assert!(until(|| line.is_closed()).await);
    });
}

/// The same for a session, where the inbox itself lets the thief stay.
#[test]
fn a_session_ends_with_the_helper_key_that_opened_it() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    // It looks for new keys all the time, and finds that nobody's day is over.
    let lenient: Clock = || at(end() - 30 * MINUTE);
    NOW.store(end() - 25 * HOUR, Ordering::SeqCst);
    run(async {
        let (owner, bob, thief) = (Person::new(clock), Person::new(clock), Person::new(stands_still));
        let (_relay, target) = relay_of(&owner, lenient).await;
        let (home, heard) = join("bob", &bob, ("alice", &thief), &target).await;
        let (line, read) = join("alice", &thief, ("bob", &bob), &target).await;
        line.send(&direct("bob"), "in her name").await.unwrap();
        assert_eq!(heard.next_text().await, "in her name");
        NOW.store(end() - 50 * MINUTE, Ordering::SeqCst);
        [&owner, &bob].into_iter().for_each(Person::unlock);
        NOW.store(end() + 9 * MINUTE, Ordering::SeqCst);
        a_while().await;
        line.send(&direct("bob"), "still her day, nearly").await.unwrap();
        assert_eq!(heard.next_text().await, "still her day, nearly");
        NOW.store(end() + 10 * MINUTE, Ordering::SeqCst);
        a_while().await;
        assert!(!home.is_closed() && !line.is_closed(), "only the session is over: {:?}", heard.notices());
        let _ = line.send(&direct("bob"), "too late").await;
        let _ = home.send(&direct("alice"), "for Alice alone").await;
        a_while().await;
        assert!(heard.no_messages() && read.no_messages());
    });
}

/// Whoever is in the inbox's place, with a stolen helper key of its owner, can't renew it with that, nor with anything else.
#[test]
fn a_forged_renewal_keeps_no_login_open() {
    use chatty::protocol::{FrameReader, FrameWriter, Message};
    static NOW: AtomicU64 = AtomicU64::new(0);
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    run(async {
        for genuine in [false, true] {
            NOW.store(end() - 25 * HOUR, Ordering::SeqCst);
            let (owner, alice) = (Person::new(stands_still), Person::new(clock));
            let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
            let target = Target::new(HOST, listener.local_addr().unwrap().port(), Security::Plain, *owner.signer.public());
            let (say, mut said) = tokio::sync::mpsc::unbounded_channel::<Message>();
            let (nonce_tx, nonce_rx) = tokio::sync::oneshot::channel();
            let stolen = owner.signer.clone();
            tokio::spawn(async move {
                let (read, write) = listener.accept().await.unwrap().0.into_split();
                let (mut reader, mut writer) = (FrameReader::new(read, None), FrameWriter::new(write));
                let Message::Hello { nonce, .. } = reader.receive().await.unwrap() else { panic!("no hello") };
                writer.send(&challenge(&nonce, &stolen, HOST)).await.unwrap();
                reader.receive().await.unwrap();
                writer.send(&Message::Welcome).await.unwrap();
                nonce_tx.send(nonce).unwrap();
                loop {
                    tokio::select! {
                        message = said.recv() => {
                            let Some(message) = message else { return };
                            let _ = writer.send(&message).await;
                        }
                        got = reader.receive() => if got.is_err() { return },
                    }
                }
            });
            let recorder = Arc::new(Recorder::default());
            let contacts = Arc::new(Mutex::new(HashMap::<String, PublicIdentity>::new()));
            let line = Client::connect("alice", alice.signer.clone(), contacts, recorder, None, options(), &target).await.unwrap();
            let nonce = nonce_rx.await.unwrap();
            NOW.store(end() - 30 * MINUTE, Ordering::SeqCst);
            alice.unlock();
            a_while().await;
            // The same day again; someone else's newer one; and the owner's newer one, for another login or for this one.
            let newer = Signer::with_clock(Helper::new(&owner.identity, clock()), clock);
            let other = Signer::with_clock(Helper::new(&Identity::generate(), clock()), clock);
            say.send(challenge(&nonce, &owner.signer, HOST)).unwrap();
            say.send(challenge(&nonce, &other, HOST)).unwrap();
            say.send(challenge(&[7; 32], &newer, HOST)).unwrap();
            if genuine {
                say.send(challenge(&nonce, &newer, HOST)).unwrap();
            }
            a_while().await;
            NOW.store(end(), Ordering::SeqCst); // now her new key signs, and she renews her side
            a_while().await;
            assert!(!line.is_closed());
            NOW.store(end() + 10 * MINUTE, Ordering::SeqCst);
            a_while().await;
            assert_eq!(!line.is_closed(), genuine);
        }
    });
}

/// A friend who left long ago isn't told of once a day, because Chatty tried to renew the session with them.
#[test]
fn a_renewal_for_a_friend_who_left_says_nothing() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    let clock: Clock = || at(NOW.load(Ordering::SeqCst));
    NOW.store(end() - 25 * HOUR, Ordering::SeqCst);
    run(async {
        let (bob, alice) = (Person::new(clock), Person::new(clock));
        let (_relay, target) = relay_of(&bob, clock).await;
        let (home, heard) = join("bob", &bob, ("alice", &alice), &target).await;
        let (line, read) = join("alice", &alice, ("bob", &bob), &target).await;
        line.send(&direct("bob"), "bye").await.unwrap();
        assert_eq!(heard.next_text().await, "bye");
        home.send(&direct("alice"), "see you").await.unwrap();
        assert_eq!(read.next_text().await, "see you");
        a_while().await;
        line.close().await;
        a_while().await;
        let before = heard.notices();
        NOW.store(end() - 30 * MINUTE, Ordering::SeqCst);
        bob.unlock();
        for minute in 0..3 {
            NOW.store(end() + minute * MINUTE, Ordering::SeqCst);
            a_while().await;
        }
        assert_eq!(heard.notices(), before);
        assert!(!home.is_closed());
        // What Bob writes himself is told, as ever.
        let _ = home.send(&direct("alice"), "are you there?").await;
        assert!(until(|| heard.notices().iter().any(|said| said.contains("alice is not online"))).await);
    });
}
