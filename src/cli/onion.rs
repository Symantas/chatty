//! `chatty tor` and `chatty direct`: Tor, and chatting without a relay.

use std::sync::Arc;

use crate::hardening::harden_process;
use crate::keystore::{make_private_dir, KeyStore, Relay, TorSetting};
use crate::{tor, tor_bundle};

use super::*;

pub(super) fn cmd_tor(action: &TorAction, store: &Arc<KeyStore>) -> Result<()> {
    match action {
        TorAction::Status => {
            unlock(store, true)?;
            let Some(setting) = store.tor()? else {
                println!(
                    "Tor is off: your relay sees your IP address. Turn it on with 'chatty tor on' (it needs Tor, and offers to get it)."
                );
                return Ok(());
            };
            println!("Tor is on: relays are reached only through Tor at {}.", setting.socks);
            match runtime()?.block_on(tor::probe(setting.socks)) {
                Ok(()) => println!("Tor answers."),
                Err(e) => println!("Tor does not answer right now, so Chatty cannot connect: {e}"),
            }
        }
        TorAction::On { socks } => {
            unlock(store, true)?;
            let setting = TorSetting { socks: *socks };
            if let Err(e) = runtime()?.block_on(tor::probe(*socks)) {
                println!("Note: {e}");
                println!("Chatty will not connect until Tor answers there.");
            }
            if !socks.ip().is_loopback() {
                println!(
                    "Note: {} is another computer. The way from here to it is not protected by Tor: use it only \
                     if it is your own Tor gateway on a network you trust.",
                    socks.ip()
                );
            }
            store.set_tor(Some(setting))?;
            println!("Tor is on: from now on Chatty reaches relays only through Tor at {socks}, never directly.");
            println!("Relays see a Tor exit (or nothing, for a .onion relay), not your IP address.");
            if own_relay(store, &store.home.join("relay")).is_ok_and(|own| own.is_some()) {
                println!(
                    "Your own relay runs on this computer, though: friends still reach it at your address. \
                     To hide that too, run the relay as an onion service."
                );
            }
        }
        TorAction::Off { yes } => {
            unlock(store, true)?;
            if store.tor()?.is_none() {
                println!("Tor is already off.");
                return Ok(());
            }
            if !yes && !confirm("Your relay will then see your IP address. Turn Tor off?")? {
                return fail("nothing changed");
            }
            store.set_tor(None)?;
            println!("Tor is off: Chatty reaches relays directly, and they see your IP address.");
            if store.relay()?.is_some_and(|relay| tor::is_onion(&relay.host)) {
                println!("Your relay is an onion service, which only Tor can reach: turn Tor on again to chat there.");
            }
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
        && confirm("Chatty needs a newer Tor, or has none. Get it from torproject.org, for Chatty only?")?
    {
        println!("Getting Tor...");
        tor_bundle::get(&|_| {}).map_err(CliError::Message)?;
    }
    Ok(())
}

/// Your inbox's certificate and onion keys, in your Chatty home: apart from `relay/`, a relay you share.
pub(super) const INBOX_DIR: &str = "inbox";

pub(super) fn cmd_direct(action: &DirectAction, store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    let on = store.direct()?;
    match action {
        DirectAction::Status => match on {
            None => {
                println!("Relay-free mode is off: you chat through a relay. Turn it on with 'chatty direct on' (it needs Tor, and offers to get it).")
            }
            Some(own) => {
                println!("Relay-free mode is on: you and your friends connect directly, over Tor. Your inbox: {}", describe_relay(&own));
                if let Some(text) = without_inbox(store) {
                    println!("{text}");
                }
            }
        },
        DirectAction::On => {
            offer_tor()?;
            match on {
                Some(_) => println!("Relay-free mode is already on."),
                None => {
                    println!("Making your inbox, a Tor onion service (Tor runs for a moment to make its address)...");
                    make_inbox(store)?;
                    println!(
                        "Relay-free mode is on: from now on 'chatty' connects you and your friends directly, over Tor, with no relay."
                    );
                    println!("Nobody in between sees who you write to or when. Friends reach you while your chat is open.");
                }
            }
            if let Some(text) = without_inbox(store) {
                println!("{text}");
            }
            println!(
                "Your new invite code. Send it to every friend, also those who have you already: they add it with 'chatty add <code>'."
            );
            println!("{}", own_invite(store, *identity.public())?.encode());
        }
        DirectAction::Off { yes } => {
            if on.is_none() {
                println!("Relay-free mode is already off.");
                return Ok(());
            }
            if !yes && !confirm("You will chat through a relay again, which sees who you write to and when. Turn relay-free mode off?")? {
                return fail("nothing changed");
            }
            store.set_direct(None)?;
            println!("Relay-free mode is off. Friends who use it cannot reach you now.");
            match store.relay()? {
                Some(relay) => println!("You chat on your relay again: {}", describe_relay(&relay)),
                None => println!("You have no relay saved: add a friend's invite with 'chatty add <code>', or run one with 'chatty host'."),
            }
            println!("Your inbox's keys are kept, so turning it on again gives the same address.");
        }
    }
    Ok(())
}

/// Make your inbox (or find the one you had: its keys are kept) and turn relay-free mode on.
pub(super) fn make_inbox(store: &KeyStore) -> Result<Relay> {
    harden_process(); // before the inbox's private keys are made
    make_private_dir(&store.home)?;
    let own = make_onion(&store.home.join(INBOX_DIR), DEFAULT_PORT)?;
    store.set_direct(Some(own.clone()))?;
    Ok(own)
}

/// In relay-free mode: the contacts whose inbox you do not know, if any, and what to do.
pub(super) fn without_inbox(store: &KeyStore) -> Option<String> {
    let snapshot = store.snapshot().ok()?;
    let missing: Vec<&str> = snapshot.contacts.keys().filter(|name| !snapshot.inboxes.contains_key(*name)).map(String::as_str).collect();
    (!missing.is_empty()).then(|| {
        format!(
            "you have no inbox yet for {}: until they run 'chatty direct on' and you add their new invite code, \
             you can only chat if they connect to you",
            missing.join(", ")
        )
    })
}
