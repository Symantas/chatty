// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty bridges`: the ways into Tor for where it is blocked.

use std::sync::Arc;

use crate::bridges::{forget, named, Bridges};
use crate::keystore::KeyStore;

use super::*;

pub(super) fn cmd_bridges(action: &BridgesAction, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    crate::bridges::take_note().iter().for_each(|note| println!("Note: {note}."));
    match action {
        BridgesAction::Status => match store.bridges()? {
            Some(bridges) => println!("Chatty reaches Tor only through your bridges:\n{bridges}"),
            None => println!("You have no bridges: Chatty reaches Tor directly. Where Tor is blocked: 'chatty bridges set FILE', with lines from bridges.torproject.org"),
        },
        BridgesAction::Set { file } => {
            let bridges = Bridges::read(file).map_err(CliError::Message)?;
            store.set_bridges(Some(&bridges.text()))?;
            println!("Chatty reaches Tor only through these bridges ({}) from its next start.", bridges.len());
        }
        BridgesAction::Off => {
            for file in forget(store).map_err(CliError::Message)? {
                println!("Your list of bridges is kept as {}, which Chatty does not use.", file.display());
            }
            println!("Chatty reaches Tor without bridges from its next start.");
        }
    }
    if let Some(file) = named() {
        println!("But CHATTY_BRIDGES is set: as long as it is, the bridges in {} are used.", file.display());
    }
    Ok(())
}
