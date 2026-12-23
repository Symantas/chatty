// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty direct`: your address on Tor.

use std::sync::Arc;

use crate::crypto::PublicIdentity;
use crate::hardening::harden_process;
use crate::keystore::{make_private_dir, KeyStore, Relay};
use crate::tor_bundle;

use super::*;

/// Your inbox's certificate and onion keys, in your Chatty home.
pub(super) const INBOX_DIR: &str = "inbox";

pub(super) fn cmd_direct(action: &DirectAction, store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    crate::bridges::take_note().iter().for_each(|note| println!("Note: {note}."));
    match (action, store.direct()?) {
        (DirectAction::Status, None) => {
            println!("You have no address yet: 'chatty direct on' makes one (it needs Tor, and offers to get it).")
        }
        (DirectAction::Status, Some(own)) => {
            println!("You and your friends connect directly, over Tor. Your address: {}", describe_relay(&own));
            without_inbox(store).iter().for_each(|text| println!("{text}"));
        }
        (DirectAction::On, on) => {
            match on {
                Some(_) => {
                    offer_tor()?;
                    println!("You have your address already.");
                }
                None => go_direct(store)?,
            }
            without_inbox(store).iter().for_each(|text| println!("{text}"));
            show_invite(store, *identity.public())?;
        }
    }
    Ok(())
}

/// Offer to get Tor, if there is none here that Chatty can use.
pub(super) fn offer_tor() -> Result<()> {
    let chosen = std::env::var_os("CHATTY_TOR").is_some(); // that one is used, whatever is here
    if !chosen
        && tor_bundle::find().is_none()
        && interactive()
        && confirm_default_yes(
            "Chatty reaches your friends through Tor, and has none, or an old one. Get it from torproject.org, for Chatty only? \
             (Unless there is a Tor here to get it through, whoever watches your network can see that you do.)",
        )
    {
        println!("Getting Tor...");
        tor_bundle::get_in_the_open(&|_| {}).map_err(CliError::Message)?;
    }
    Ok(())
}

/// Get Tor, if there is none, and make your inbox.
pub(super) fn go_direct(store: &KeyStore) -> Result<()> {
    offer_tor()?;
    println!("Making your address, a Tor onion service (Tor runs for a moment)...");
    make_inbox(store)?;
    println!("Nobody in between sees who you write to or when, or learns where you are. Friends reach you while your chat is open.");
    Ok(())
}

pub(super) fn show_invite(store: &KeyStore, key: PublicIdentity) -> Result<()> {
    println!("Your invite code. Send it to every friend, also those who only have an older one: they add it with 'chatty add <code>'.");
    println!("{}", own_invite(store, key)?.encode());
    Ok(())
}

/// Make your inbox (or find the one you had: its keys are kept).
pub(super) fn make_inbox(store: &KeyStore) -> Result<Relay> {
    harden_process(); // before the inbox's private keys are made
    make_private_dir(&store.home)?;
    let own = make_onion(&store.home.join(INBOX_DIR), INBOX_PORT)?;
    store.set_direct(Some(own.clone()))?;
    Ok(own)
}

/// The contacts whose inbox you do not know, if any, and what to do.
pub(super) fn without_inbox(store: &KeyStore) -> Option<String> {
    let snapshot = store.snapshot().ok()?;
    let missing: Vec<&str> = snapshot.contacts.keys().filter(|name| !snapshot.inboxes.contains_key(*name)).map(String::as_str).collect();
    (!missing.is_empty()).then(|| {
        format!(
            "you have no address yet for {}: until you add their new invite code (it starts with chatty2.), \
             you can only chat if they connect to you",
            missing.join(", ")
        )
    })
}
