// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The commands for your contacts, groups and invite codes.

use std::sync::Arc;

use crate::crypto::PublicIdentity;
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Relay};

use super::*;

/// Your invite: who you are, and your inbox.
pub(super) fn own_invite(store: &KeyStore, key: PublicIdentity) -> std::result::Result<Invite, KeyStoreError> {
    let snapshot = store.snapshot()?;
    let inbox = snapshot
        .direct
        .clone()
        .ok_or_else(|| KeyStoreError::refused("you have no address to put in an invite code yet: chatty direct on"))?;
    Ok(Invite::with_inbox(&snapshot.username, key, inbox))
}

/// The inbox in a friend's invite. Codes from before 0.5 have a relay in it, or nothing.
pub(super) fn inbox_in(invite: &Invite) -> std::result::Result<&Relay, String> {
    invite.inbox().ok_or_else(|| {
        format!(
            "this code is from a Chatty that uses a relay, and there are none any more. Ask {} to install the newest Chatty \
             and to send you the code it shows: it starts with chatty2.",
            invite.username
        )
    })
}

pub(super) fn cmd_invite(store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?; // the key you really hold, not what a file claims
    let invite = own_invite(store, *identity.public())?;
    println!("{}", invite.encode());
    println!(
        "Send this line to your friends: they add you with 'chatty add <code>'. It is not secret. Then compare your \
         safety number, {}, on a call or in person.",
        identity.public().fingerprint()
    );
    if let Some(inbox) = invite.inbox() {
        println!("Compare your address on Tor too. It starts and ends with: {}", address_ends(inbox));
    }
    Ok(())
}

pub(super) fn cmd_add(code: &str, yes: bool, store: &Arc<KeyStore>) -> Result<()> {
    let invite = Invite::decode(code)?;
    inbox_in(&invite).map_err(CliError::Message)?;
    verify_invite(&invite, yes)?;
    unlock(store, true)?;
    add_invited(store, &invite, !yes)
}

pub(super) fn verify_invite(invite: &Invite, yes: bool) -> Result<()> {
    if let Some(inbox) = invite.inbox() {
        let name = &invite.username;
        println!("{name}'s address on Tor: {}", describe_relay(inbox));
        println!("Compare how it starts and ends with {name} too: {} ('chatty direct' shows it to them)", address_ends(inbox));
    }
    confirm_safety_number(&invite.username, &invite.key, yes)
}

/// Add a verified invite's contact, and their inbox.
pub(super) fn add_invited(store: &KeyStore, invite: &Invite, ask_first: bool) -> Result<()> {
    let inbox = inbox_in(invite).map_err(CliError::Message)?;
    store.add_contact(&invite.username, invite.key)?;
    println!("Added {}.", invite.username);
    save_inbox(store, &invite.username, inbox, ask_first)
}

/// Save a contact's inbox, asking before replacing a different one.
pub(super) fn save_inbox(store: &KeyStore, name: &str, inbox: &Relay, ask_first: bool) -> Result<()> {
    match store.inbox(name)? {
        Some(current) if current == *inbox => {}
        Some(current) => {
            println!("{name} has a new address. The one you had: {}.", describe_relay(&current));
            println!("If {name} has not set up Chatty again, someone may have changed the code on its way to you: say no.");
            if !(ask_first && confirm(&format!("Replace it with {}?", describe_relay(inbox)))?) {
                println!("Kept the address you had for {name}. To take the new one, add their invite code again: chatty add <code>");
                return Ok(());
            }
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("{name}'s address is now {}.", describe_relay(inbox));
        }
        None => {
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("Saved {name}'s address.");
        }
    }
    if store.direct()?.is_none() {
        println!("Next, make your own address, and send {name} your code: chatty direct on");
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
