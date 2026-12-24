// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What ties your key file to this computer: a secret that only its keyring
//! holds, and the recovery code that brings the secret back.
//!
//! A copy of `identity.key` is then of no use elsewhere, whatever your
//! passphrase is: opening it takes the passphrase and the secret. The secret is
//! random and never typed, so there is nothing to guess. A lost keyring (a new
//! computer, Windows set up again) would lock you out for good, so the key file
//! also holds the secret sealed under the recovery code, which only you have.
//! The code replaces the secret, not the passphrase: a paper that someone finds
//! opens nothing by itself.
//!
//! Malware that runs as you can usually read your keyring, as it can your files.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::crypto::{self, DeviceSecret};
use crate::keystore::{keyring_missing, KeyStoreError};

// --- the recovery code ---------------------------------------------------------------

/// 128 random bits: far too many to guess, so no slow key derivation is needed.
pub const CODE_SECRET: usize = 16;
/// Finds a mistyped code, all but once in four billion times.
const CODE_CHECK: usize = 4;
/// As written: five bits a character.
const CODE_CHARS: usize = (CODE_SECRET + CODE_CHECK) * 8 / 5;
const CODE_DOMAIN: &[u8] = b"chatty/recovery-code/v1";
/// Crockford's base 32: no I, L, O or U, which are easily misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The code to write down when your key is tied to this computer.
pub struct RecoveryCode(Zeroizing<[u8; CODE_SECRET]>);

impl RecoveryCode {
    pub fn generate() -> RecoveryCode {
        let mut secret = Zeroizing::new([0; CODE_SECRET]);
        crypto::fill_random(secret.as_mut_slice());
        RecoveryCode(secret)
    }

    pub fn secret(&self) -> &[u8; CODE_SECRET] {
        &self.0
    }

    /// Eight groups of four, as `7K2M-...`.
    pub fn text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; CODE_SECRET + CODE_CHECK]);
        bytes[..CODE_SECRET].copy_from_slice(self.0.as_slice());
        bytes[CODE_SECRET..].copy_from_slice(&check(&self.0));
        let mut text = Zeroizing::new(String::with_capacity(CODE_CHARS + CODE_CHARS / 4));
        for at in 0..CODE_CHARS {
            if at > 0 && at % 4 == 0 {
                text.push('-');
            }
            let value = (0..5).fold(0, |value, bit| (value << 1) | bit_at(bytes.as_slice(), at * 5 + bit));
            text.push(char::from(ALPHABET[usize::from(value)]));
        }
        text
    }

    /// Read a code as people type it: in either case, with or without the
    /// dashes and spaces, O for 0, and I or L for 1.
    pub fn parse(text: &str) -> Result<RecoveryCode, String> {
        let mut bytes = Zeroizing::new([0u8; CODE_SECRET + CODE_CHECK]);
        let mut count = 0;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let value = ALPHABET.iter().position(|&known| char::from(known) == c);
            let value = value.ok_or_else(|| format!("{c:?} is in no recovery code: look at that character again"))?;
            if count < CODE_CHARS {
                for bit in 0..5 {
                    let place = count * 5 + bit;
                    bytes[place / 8] |= (((value >> (4 - bit)) & 1) as u8) << (7 - place % 8);
                }
            }
            count += 1;
        }
        if count != CODE_CHARS {
            return Err(format!("a recovery code has {CODE_CHARS} letters and digits, and this has {count}"));
        }
        let mut secret = Zeroizing::new([0; CODE_SECRET]);
        secret.copy_from_slice(&bytes[..CODE_SECRET]);
        if !crypto::constant_time_eq(&check(&secret), &bytes[CODE_SECRET..]) {
            return Err("this is not quite a recovery code: a character in it is wrong".into());
        }
        Ok(RecoveryCode(secret))
    }
}

impl PartialEq for RecoveryCode {
    fn eq(&self, other: &Self) -> bool {
        crypto::constant_time_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

fn check(secret: &[u8; CODE_SECRET]) -> [u8; CODE_CHECK] {
    let data = Zeroizing::new([CODE_DOMAIN, secret.as_slice()].concat());
    let digest = crypto::sha256(&data);
    digest[..CODE_CHECK].try_into().expect("a digest is longer")
}

fn bit_at(bytes: &[u8], place: usize) -> u8 {
    (bytes[place / 8] >> (7 - place % 8)) & 1
}

// --- where the secret is kept -----------------------------------------------------------

/// Keeps the secrets of key files, by the name each file gives its own.
pub trait DeviceKeeper: Send + Sync {
    /// False: this computer has nowhere to keep one.
    fn available(&self) -> bool {
        true
    }
    fn get(&self, name: &str) -> Result<Option<DeviceSecret>, KeyStoreError>;
    fn set(&self, name: &str, secret: &DeviceSecret) -> Result<(), KeyStoreError>;
    fn forget(&self, name: &str) -> Result<(), KeyStoreError>;
}

/// Nowhere to keep a secret: a server without a desktop, or `CHATTY_NO_KEYRING=1`.
pub struct NoKeeper;

impl DeviceKeeper for NoKeeper {
    fn available(&self) -> bool {
        false
    }
    fn get(&self, _: &str) -> Result<Option<DeviceSecret>, KeyStoreError> {
        Ok(None)
    }
    fn set(&self, _: &str, _: &DeviceSecret) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::refused("no OS keyring was found on this computer"))
    }
    fn forget(&self, _: &str) -> Result<(), KeyStoreError> {
        Ok(())
    }
}

/// Secrets kept in memory, shared by clones: stands in for the keyring in tests.
#[derive(Clone, Default)]
pub struct MemoryKeeper(pub Arc<Mutex<HashMap<String, [u8; 32]>>>);

impl DeviceKeeper for MemoryKeeper {
    fn get(&self, name: &str) -> Result<Option<DeviceSecret>, KeyStoreError> {
        Ok(self.0.lock().unwrap().get(name).map(|secret| Zeroizing::new(*secret)))
    }
    fn set(&self, name: &str, secret: &DeviceSecret) -> Result<(), KeyStoreError> {
        self.0.lock().unwrap().insert(name.to_owned(), **secret);
        Ok(())
    }
    fn forget(&self, name: &str) -> Result<(), KeyStoreError> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

/// The OS keyring (Credential Locker, Secret Service, Keychain).
struct KeyringKeeper;

/// Apart from the rollback anchor's entries (`chatty-store-anchor`).
const KEYRING_SERVICE: &str = "chatty-device-secret";

impl KeyringKeeper {
    fn entry(name: &str) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(KEYRING_SERVICE, name)
    }
}

impl DeviceKeeper for KeyringKeeper {
    fn get(&self, name: &str) -> Result<Option<DeviceSecret>, KeyStoreError> {
        let text = match Self::entry(name).and_then(|entry| entry.get_password()) {
            Ok(text) => Zeroizing::new(text),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(e) => {
                return Err(KeyStoreError::unavailable(format!(
                    "cannot read your key's secret from your OS keyring: {e}. Unlock your keyring and try again"
                )))
            }
        };
        let mut secret = Zeroizing::new([0; 32]);
        hex::decode_to_slice(text.as_bytes(), secret.as_mut_slice())
            .map_err(|_| KeyStoreError::refused("your key's secret in your OS keyring is damaged: 'chatty recover' puts it back"))?;
        Ok(Some(secret))
    }

    fn set(&self, name: &str, secret: &DeviceSecret) -> Result<(), KeyStoreError> {
        let text = Zeroizing::new(hex::encode(secret.as_slice()));
        Self::entry(name)
            .and_then(|entry| entry.set_password(&text))
            .map_err(|e| KeyStoreError::unavailable(format!("cannot save your key's secret in your OS keyring: {e}")))
    }

    fn forget(&self, name: &str) -> Result<(), KeyStoreError> {
        match Self::entry(name).and_then(|entry| entry.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(KeyStoreError::unavailable(format!("cannot remove an old secret from your OS keyring: {e}"))),
        }
    }
}

/// Whether `CHATTY_NO_KEYRING` has Chatty do without the OS keyring (it says so, naming the variable).
pub fn keyring_off() -> bool {
    std::env::var_os("CHATTY_NO_KEYRING").is_some_and(|v| !v.is_empty())
}

/// The OS keyring if this computer has one that lasts, else none: see
/// `keystore::default_anchor`, which decides the same way. One that is there
/// but fails is still the keeper, and says why.
pub fn default_keeper() -> Box<dyn DeviceKeeper> {
    use keyring::credential::CredentialPersistence;
    if keyring_off() || !matches!(keyring::default::default_credential_builder().persistence(), CredentialPersistence::UntilDelete) {
        return Box::new(NoKeeper);
    }
    match KeyringKeeper::entry("any").and_then(|entry| entry.get_password()) {
        Err(e) if keyring_missing(&e) => Box::new(NoKeeper),
        _ => Box::new(KeyringKeeper),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_reads_back_however_it_is_typed() {
        for _ in 0..200 {
            let code = RecoveryCode::generate();
            let text = code.text();
            assert_eq!(text.split('-').map(str::len).collect::<Vec<_>>(), [4; 8]);
            assert_eq!(RecoveryCode::parse(&text).unwrap(), code);
            let loose = text.to_lowercase().replace('-', "  ").replace('0', "o").replace('1', "l");
            assert_eq!(RecoveryCode::parse(&format!(" {loose}\n")).unwrap(), code);
        }
    }

    #[test]
    fn the_written_form_never_changes() {
        // Codes on paper must stay readable by every later version.
        let code = RecoveryCode(Zeroizing::new(std::array::from_fn(|i| i as u8 * 17)));
        assert_eq!(*code.text(), GOLDEN);
        assert_eq!(RecoveryCode::parse(GOLDEN).unwrap(), code);
    }

    const GOLDEN: &str = "008J-4CT4-ANK7-F24S-NAXW-SQFE-ZZKB-D3TP";

    #[test]
    fn any_wrong_or_swapped_character_is_found() {
        let text = RecoveryCode::generate().text().replace('-', "");
        for at in 0..text.len() {
            for other in ALPHABET.iter().map(|&b| char::from(b)).filter(|c| !text[at..].starts_with(*c)) {
                let wrong = format!("{}{other}{}", &text[..at], &text[at + 1..]);
                assert!(RecoveryCode::parse(&wrong).unwrap_err().contains("wrong"));
            }
            assert!(RecoveryCode::parse(&text[..at]).unwrap_err().contains("32"));
        }
        assert!(RecoveryCode::parse(&format!("{text}0")).unwrap_err().contains("33"));
        assert!(RecoveryCode::parse(&text.replacen(|_| true, "U", 1)).unwrap_err().contains("'U'"));
        assert!(RecoveryCode::parse("š").is_err());
    }
}
