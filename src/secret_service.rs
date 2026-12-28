// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The keyring of a Linux desktop (GNOME Keyring, KWallet, KeePassXC and
//! others), asked over D-Bus. The `keyring` library does this too, but only with
//! a D-Bus library that has a known fault.
//!
//! An entry is found by, and gets, the same attributes as with that library, so
//! what earlier versions of Chatty saved is still there, and they find what this
//! one saves.

use std::any::Any;
use std::collections::HashMap;

use keyring::credential::{Credential, CredentialApi};
use keyring::{Entry, Error, Result};
use secret_service::blocking::{Item, SecretService};
use secret_service::{EncryptionType, Error as Failure};
use zeroize::Zeroizing;

/// The keyring that the desktop saves to by itself.
const TARGET: &str = "default";

/// The entry `name` of `service`. This asks the keyring nothing yet.
pub fn entry(service: &str, name: &str) -> Entry {
    if crate::parts::launcher::does_the_rest().is_some() {
        if let Some(entry) = crate::parts::launcher::KeyringEntry::new(service, name) {
            return Entry::new_with_credential(Box::new(entry));
        }
    }
    let credential: Box<Credential> = Box::new(Secret { service: service.to_owned(), name: name.to_owned() });
    Entry::new_with_credential(credential)
}

struct Secret {
    service: String,
    name: String,
}

impl Secret {
    /// What an entry is found by.
    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([("service", self.service.as_str()), ("username", self.name.as_str()), ("target", TARGET)])
    }

    /// Do `action` with the only item that fits, unlocked: the desktop may ask you to.
    fn with_item<T>(&self, keyring: &SecretService, action: impl Fn(&Item) -> std::result::Result<T, Failure>) -> Result<T> {
        let found = keyring.search_items(self.attributes()).map_err(failure)?;
        if found.unlocked.is_empty() && found.locked.is_empty() {
            // Some programs hide the whole keyring while it is locked. That fails here: it must not look like no entry.
            keyring.get_default_collection().map_err(failure)?;
        }
        let locked = found.unlocked.is_empty();
        let mut items = found.unlocked.iter().chain(&found.locked);
        let item = items.next().ok_or(Error::NoEntry)?;
        if items.next().is_some() {
            // Which of them is right can't be told: never pick one.
            return Err(Error::PlatformFailure(format!("it has more than one entry {} of {}", self.name, self.service).into()));
        }
        if locked {
            item.unlock().map_err(failure)?;
        }
        action(item).map_err(failure)
    }
}

impl CredentialApi for Secret {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        let keyring = connect()?;
        match self.with_item(&keyring, |item| item.set_secret(secret, "text/plain")) {
            Err(Error::NoEntry) => {}
            other => return other,
        }
        let collection = keyring.get_default_collection().map_err(failure)?;
        if collection.is_locked().map_err(failure)? {
            collection.unlock().map_err(failure)?;
        }
        let mut attributes = self.attributes();
        attributes.insert("application", "rust-keyring");
        let label = format!("{}@{}:{TARGET}", self.name, self.service);
        collection.create_item(&label, attributes, secret, true, "text/plain").map_err(failure)?;
        Ok(())
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        self.with_item(&connect()?, |item| item.get_secret())
    }

    fn get_password(&self) -> Result<String> {
        String::from_utf8(self.get_secret()?).map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            Error::BadEncoding(Vec::new())
        })
    }

    fn delete_credential(&self) -> Result<()> {
        self.with_item(&connect()?, |item| item.delete())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Secrets cross D-Bus encrypted, under a key made for this connection.
fn connect() -> Result<SecretService<'static>> {
    SecretService::connect(EncryptionType::Dh).map_err(|e| {
        // No D-Bus at all, as on a server: `keystore::keyring_missing` knows it by this name.
        let none = matches!(&e, Failure::Zbus(zbus::Error::Connection(e, _)) if e.kind() == std::io::ErrorKind::NotFound);
        failure(if none { Failure::Unavailable } else { e })
    })
}

fn failure(error: Failure) -> Error {
    match error {
        Failure::Locked | Failure::NoResult | Failure::Prompt | Failure::PromptDisconnected => Error::NoStorageAccess(Box::new(error)),
        _ => Error::PlatformFailure(Box::new(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::keyring_missing;

    /// The answer in a process of its own, with only `address` as its D-Bus.
    fn asked_at(address: &str) -> String {
        const ASKED: &str = "CHATTY_TEST_DBUS";
        if std::env::var_os(ASKED).is_some() {
            let error = entry("chatty-test", "nobody").get_password().unwrap_err();
            println!("missing: {}", keyring_missing(&error));
            std::process::exit(0);
        }
        let test = std::thread::current().name().unwrap().to_owned();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", &test, "--nocapture"]).env(ASKED, "1").env("DBUS_SESSION_BUS_ADDRESS", address);
        String::from_utf8_lossy(&child.output().unwrap().stdout).into_owned()
    }

    #[test]
    fn a_computer_without_d_bus_has_no_keyring() {
        let said = asked_at("unix:path=/nonexistent/chatty-test");
        assert!(said.contains("missing: true"), "{said}");
    }

    #[test]
    fn a_d_bus_that_fails_is_not_a_missing_keyring() {
        // One that hangs up at once.
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("bus");
        let bus = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || while bus.accept().is_ok() {});
        let said = asked_at(&format!("unix:path={}", path.display()));
        assert!(said.contains("missing: false"), "{said}");
    }
}
