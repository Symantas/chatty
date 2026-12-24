// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How an attack on Chatty ends, and the mark for one that still succeeds.
//!
//! Each weakness we know of has a test that attacks a real Chatty (`attacks_*.rs`).
//! While the weakness is there, the test is marked with the phase that is to close it:
//!
//! ```ignore
//! open_until("phase 2", the_attack()); // passes while the attack gets in, fails once it does not
//! closed(the_attack());                // passes while the attack is refused
//! ```
//!
//! So whoever closes one is told to turn `open_until` into `closed`, and it stays closed.
//! `#[should_panic]` would not do: a test that is itself broken would pass under it.
//! An attack that could not be tried is neither: it panics, or says [`Outcome::CannotRun`].

/// How an attack ended.
#[derive(Debug)]
#[allow(dead_code)] // not every test program meets all three
pub enum Outcome {
    /// It worked. What it got, as proof.
    GotIn(String),
    /// Chatty, or the system, kept it out. How that showed.
    Refused(String),
    /// This computer lacks what the attack needs (a program, a desktop): it proves nothing.
    CannotRun(String),
}

/// An attack that works today, and what is to stop it. Fails once it is stopped, so that the mark goes.
#[allow(dead_code)]
#[track_caller]
pub fn open_until(phase: &str, outcome: Outcome) {
    match outcome {
        Outcome::GotIn(proof) => println!("attack: {}: GOT IN, open until {phase}: {proof}", name()),
        Outcome::Refused(how) => panic!("this attack no longer works ({how}). If {phase} closed it, mark it `closed`"),
        Outcome::CannotRun(why) => skip(&why),
    }
}

/// An attack that must not work.
#[allow(dead_code)]
#[track_caller]
pub fn closed(outcome: Outcome) {
    match outcome {
        Outcome::Refused(how) => println!("attack: {}: refused: {how}", name()),
        Outcome::GotIn(proof) => panic!("the attack got in: {proof}"),
        Outcome::CannotRun(why) => skip(&why),
    }
}

/// Only where `CHATTY_ATTACKS_REQUIRED` is not set: CI sets it, so that no attack is skipped there unseen.
#[track_caller]
fn skip(why: &str) {
    assert!(std::env::var_os("CHATTY_ATTACKS_REQUIRED").is_none(), "the attack could not be tried: {why}");
    println!("attack: {}: SKIPPED: {why}", name());
}

/// The test that this is, as the test program calls its threads.
fn name() -> String {
    std::thread::current().name().unwrap_or("?").to_owned()
}
