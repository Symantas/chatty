// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The commands for your contacts, groups and invite codes.

use std::sync::Arc;

use crate::crypto::PublicIdentity;
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Relay};

use super::*;

/// Your invite: with your inbox in relay-free mode, else with your relay.
pub(super) fn own_invite(store: &KeyStore, key: PublicIdentity) -> std::result::Result<Invite, KeyStoreError> {
    let snapshot = store.snapshot()?;
    Ok(match &snapshot.direct {
        Some(inbox) => Invite::with_inbox(&snapshot.username, key, inbox.clone()),
        None => Invite::new(&snapshot.username, key, snapshot.relay.clone()),
    })
}

pub(super) fn cmd_invite(store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?; // the key you really hold, not what a file claims
    println!("{}", own_invite(store, *identity.public())?.encode());
    println!(
        "Send this line to your friends: they add you with 'chatty add <code>'. It is not secret. Then compare your \
         safety number, {}, on a call or in person.",
        identity.public().fingerprint()
    );
    Ok(())
}

pub(super) fn cmd_add(code: &str, yes: bool, store: &Arc<KeyStore>) -> Result<()> {
    let invite = Invite::decode(code)?;
    verify_invite(&invite, yes)?;
    unlock(store, true)?;
    add_invited(store, &invite, !yes)
}

pub(super) fn verify_invite(invite: &Invite, yes: bool) -> Result<()> {
    if let Some(relay) = invite.relay() {
        println!("{} chats on relay {}", invite.username, describe_relay(relay));
    }
    if let Some(inbox) = invite.inbox() {
        println!("{} chats without a relay, over Tor. Their inbox: {}", invite.username, describe_relay(inbox));
    }
    confirm_safety_number(&invite.username, &invite.key, yes)
}

/// Add a verified invite's contact, and learn its relay if you have none, or
/// its inbox.
pub(super) fn add_invited(store: &KeyStore, invite: &Invite, ask_first: bool) -> Result<()> {
    store.add_contact(&invite.username, invite.key)?;
    println!("Added {}.", invite.username);
    if let Some(inbox) = invite.inbox() {
        return save_inbox(store, &invite.username, inbox, ask_first);
    }
    let (Some(relay), current) = (invite.relay(), store.relay()?) else { return Ok(()) };
    if Some(relay) == current.as_ref() {
        return Ok(());
    }
    if let Some(current) = current {
        println!("Your relay is {}.", describe_relay(&current));
        let switch = ask_first && confirm(&format!("Switch to {}'s relay, {}?", invite.username, describe_relay(relay)))?;
        if !switch {
            println!("Kept your relay. To switch later: {}", relay_command(relay));
            return Ok(());
        }
    }
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay is now {}.", describe_relay(relay));
    tor_hint(store, relay)
}

/// Save a contact's inbox, asking before replacing a different one.
pub(super) fn save_inbox(store: &KeyStore, name: &str, inbox: &Relay, ask_first: bool) -> Result<()> {
    match store.inbox(name)? {
        Some(current) if current == *inbox => {}
        Some(current) => {
            println!("{name}'s inbox was {}.", describe_relay(&current));
            if !(ask_first && confirm(&format!("Replace it with {}?", describe_relay(inbox)))?) {
                println!("Kept {name}'s inbox. To take the new one, add their invite code again: chatty add <code>");
                return Ok(());
            }
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("{name}'s inbox is now {}.", describe_relay(inbox));
        }
        None => {
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("Saved {name}'s inbox.");
        }
    }
    if store.direct()?.is_none() {
        println!("{name} chats without a relay, over Tor: you can write to them once you do too ('chatty direct on').");
    }
    Ok(())
}

pub(super) fn cmd_remove_contact(name: &str, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, false)?;
    store.remove_contact(name)?;
    println!("Removed {name}.");
    Ok(())
}

pub(super) fn cmd_contacts(store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, false)?;
    let contacts = store.contacts()?;
    if contacts.is_empty() {
        println!("No contacts yet. Add a friend from their invite code: chatty add <code>");
    }
    for (name, key) in contacts {
        println!("{name:<16} {}", key.fingerprint());
    }
    Ok(())
}

pub(super) fn cmd_group(action: &Option<GroupAction>, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    match action {
        Some(GroupAction::Create { name, members }) => {
            store.create_group(name, members)?;
            println!("Created group {name}.");
        }
        Some(GroupAction::Add { name, member }) => {
            store.add_group_member(name, member)?;
            println!("Added {member} to {name}.");
        }
        None => {
            let groups = store.groups()?;
            if groups.is_empty() {
                println!("No groups yet. Create one with: chatty group create <name> <members...>");
            }
            for (name, members) in groups {
                println!("{name}: {}", members.join(", "));
            }
        }
    }
    Ok(())
}
