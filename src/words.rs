// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Names and passphrases made of random words, and how hard a passphrase is to guess.
//!
//! The words are the English list of BIP 39 (words.txt, unchanged from
//! github.com/bitcoin/bips): 2048 short, common words, each
//! told apart by its first four letters. A word picked at random from it is 11 bits.

use std::sync::LazyLock;

use zeroize::Zeroizing;

use crate::crypto::random_bytes;

static WORDS: LazyLock<Vec<&str>> = LazyLock::new(|| include_str!("words.txt").lines().collect());

/// Words in a passphrase made here: 55 bits, and the key file makes every guess slow.
const WORDS_IN_PASSPHRASE: usize = 5;
/// The longest word in a name made here.
const SHORT: usize = 5;
/// The guesses that a new passphrase must withstand, as a power of ten.
const GUESSES: f64 = 12.0;

fn word() -> &'static str {
    // 2048 divides what two bytes can be, so every word is as likely.
    WORDS[usize::from(u16::from_le_bytes(random_bytes())) % WORDS.len()]
}

/// A username that says nothing about you: two short words, such as `vague_otter`.
pub fn username() -> String {
    let short = || std::iter::repeat_with(word).find(|word| word.len() <= SHORT).expect("this goes on until there is one");
    format!("{}_{}", short(), short())
}

/// A passphrase of random words.
pub fn passphrase() -> Zeroizing<String> {
    loop {
        // Room for the longest words, so that it never moves and leaves a copy behind.
        let mut made = Zeroizing::new(String::with_capacity(WORDS_IN_PASSPHRASE * 9));
        for i in 0..WORDS_IN_PASSPHRASE {
            if i > 0 {
                made.push(' ');
            }
            made.push_str(word());
        }
        // The same word a few times over is possible, if hardly ever.
        if weakness(&made, "").is_none() {
            return made;
        }
    }
}

/// What is wrong with a new passphrase, in words; None if it is strong enough.
/// It is judged here, without the network, by how someone would guess: common
/// passwords, words, names, dates, patterns on the keyboard, and `name`, your
/// username. Only for new ones: a passphrase you have goes on working.
pub fn weakness(passphrase: &str, name: &str) -> Option<String> {
    (zxcvbn::zxcvbn(passphrase, &[name, "chatty"]).guesses_log10() < GUESSES)
        .then(|| "That is too easy to guess. Use at least four words that don't belong together.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::valid_username;

    #[test]
    fn the_list_is_whole() {
        assert_eq!(WORDS.len(), 2048);
        assert!(WORDS.is_sorted() && WORDS.iter().all(|word| (3..=8).contains(&word.len()) && valid_username(word)));
    }

    #[test]
    fn names_are_two_words_and_not_the_same_each_time() {
        let names: std::collections::BTreeSet<String> = (0..200).map(|_| username()).collect();
        assert!(names.len() > 190, "over a million are possible: {}", names.len());
        assert!(names.iter().all(|name| valid_username(name) && name.len() <= 11 && name.split('_').count() == 2), "{names:?}");
    }

    #[test]
    fn passphrases_made_here_are_strong_and_never_the_same() {
        let made: std::collections::BTreeSet<String> = (0..50).map(|_| passphrase().to_string()).collect();
        assert_eq!(made.len(), 50);
        for made in made {
            assert_eq!(made.split(' ').filter(|word| WORDS.contains(word)).count(), WORDS_IN_PASSPHRASE, "{made}");
            assert!(weakness(&made, "alice").is_none(), "{made}");
        }
    }

    #[test]
    fn what_is_easy_to_guess_is_refused() {
        for weak in
            ["", "password", "hunter2hunter2", "correcthorse", "qwertyuiop123", "iloveyou1990", "1234567890123456", "aaaaaaaaaaaaaaaaaaaa"]
        {
            assert!(weakness(weak, "alice").is_some(), "{weak}");
        }
        for strong in ["correct horse battery", "labas rytas mano drauge", "kX9#mQ2vLp!t4W", "žalias arklys šoka naktį"] {
            assert!(weakness(strong, "alice").is_none(), "{strong}");
        }
        // Your name is the first thing to try.
        assert!(weakness("zygimantas_azuolas", "bob").is_none() && weakness("zygimantas_azuolas", "zygimantas_azuolas").is_some());
    }

    #[test]
    fn any_text_can_be_judged() {
        for text in ["\u{0}\u{301}\u{202e}", "👩‍👩‍👧‍👦🏳️‍🌈", "ßẞİı", "9999-99-99 31.02.0000", " \t\n"] {
            for times in [1, 7, 60] {
                weakness(&text.repeat(times), text);
            }
        }
        weakness(&"aB1!".repeat(crate::cli::MAX_SECRET_BYTES / 4), "");
        for _ in 0..500 {
            let bytes: [u8; 24] = random_bytes();
            weakness(&String::from_utf8_lossy(&bytes), "alice");
        }
    }
}
