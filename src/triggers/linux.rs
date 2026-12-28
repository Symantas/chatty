// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What logind (or elogind) says of this session and of the computer's sleep, over the system's D-Bus.
//!
//! For as long as Chatty holds what logind calls a delay inhibitor, the computer waits before it sleeps, five seconds
//! at most. So Chatty holds one until the chats are locked, and takes a new one when the computer is awake again.
//!
//! The session tells that it is locked in two ways: some desktops wait for logind's signal `Lock`, others lock by
//! themselves and set `LockedHint` (GNOME and KDE do). A screen locker that does neither can't be heard here.

use std::future::poll_fn;
use std::os::unix::fs::MetadataExt;
use std::pin::Pin;
use std::time::Duration;

use zbus::export::futures_core::Stream;
use zbus::message::Type;
use zbus::names::OwnedUniqueName;
use zbus::{connection, Connection, Message, MessageStream, OwnedFd, OwnedObjectPath, OwnedVariant};

use super::{Asker, Seen, Session, Watching, Why};

/// Not the variable DBUS_SYSTEM_BUS_ADDRESS: whoever starts Chatty can set that, and lead it to a bus that says nothing.
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
/// Whose it has to be.
const ROOT: u32 = 0;

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER: (&str, &str) = ("/org/freedesktop/login1", "org.freedesktop.login1.Manager");
const SESSION: &str = "org.freedesktop.login1.Session";
const USER: &str = "org.freedesktop.login1.User";
const BUS: (&str, &str, &str) = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// logind waits five seconds, unless it is set otherwise. So long the key holder has to lock.
const LOCK_WITHIN: Duration = Duration::from_secs(3);
/// An answer of the bus or of logind may take so long.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
/// After that, a connection that broke is made anew, and twice as long after each that breaks at once,
const AGAIN_AFTER: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 2000 });
/// up to this.
const AT_LEAST_EVERY: Duration = Duration::from_secs(60);

/// Why nothing is heard (any more).
enum Silent {
    /// There is nobody who could say anything.
    Nobody(&'static str),
    Failed(String),
}

impl From<zbus::Error> for Silent {
    fn from(e: zbus::Error) -> Silent {
        Silent::Failed(format!("logind does not tell Chatty: {e}"))
    }
}

impl From<Silent> for Watching {
    fn from(silent: Silent) -> Watching {
        const STILL: &str = "Chatty still locks after a while without you, and once the clock shows that the computer slept";
        match silent {
            Silent::Nobody(why) => Watching::NotHere(format!("{why}. {STILL}")),
            Silent::Failed(why) => Watching::Failed(format!("{}. {STILL}", crate::protocol::printable(&why, 300))),
        }
    }
}

type Heard<T> = Result<T, Silent>;

/// Have the key holder lock whenever logind at `bus` gives a reason, for as long as this process runs.
pub fn watch(asker: Asker) {
    watch_at(&asker, SYSTEM_BUS, ROOT)
}

fn watch_at(asker: &Asker, bus: &str, owner: u32) {
    let (mut seen, mut wait) = (Seen::default(), AGAIN_AFTER);
    loop {
        let mut worked = false;
        let ended = zbus::block_on(async {
            let mut logind = Logind::find(bus, owner).await?;
            let session = logind.session().await?;
            let mut inhibitor = Some(logind.inhibitor().await?);
            // (what happened before the connection was there, too)
            if let Some(why) = seen.look(logind.look(&session).await?) {
                asker.lock(why, LOCK_WITHIN);
            }
            worked = true;
            asker.watching(Watching::All);
            let mut hidden = true;
            loop {
                match logind.next(&session).await? {
                    Said::Sleeps => {
                        hidden = asker.lock(Why::Sleep, LOCK_WITHIN);
                        inhibitor = None; // now it may
                    }
                    Said::Wakes => {
                        if !std::mem::replace(&mut hidden, true) {
                            asker.lock(Why::Slept, LOCK_WITHIN);
                        }
                        if inhibitor.is_none() {
                            inhibitor = Some(logind.inhibitor().await?);
                        }
                    }
                    Said::Locks => drop(asker.lock(Why::Desktop, LOCK_WITHIN)),
                    Said::Changed => {
                        if let Some(why) = seen.look(logind.look(&session).await?) {
                            asker.lock(why, LOCK_WITHIN);
                        }
                    }
                    Said::Ends => {
                        asker.lock(Why::Switched, LOCK_WITHIN);
                        seen = Seen::default(); // the next one is another
                        return Err::<(), _>(Silent::Failed("this session has ended".into()));
                    }
                }
            }
        });
        if let Err(silent) = ended {
            asker.watching(silent.into());
        }
        wait = if worked { AGAIN_AFTER } else { (wait * 2).min(AT_LEAST_EVERY) };
        std::thread::sleep(wait);
    }
}

/// Whether [`watch`] would work now.
pub fn could_watch() -> Watching {
    could_watch_at(SYSTEM_BUS, ROOT)
}

fn could_watch_at(bus: &str, owner: u32) -> Watching {
    let tried = zbus::block_on(async {
        let logind = Logind::find(bus, owner).await?;
        let session = logind.session().await?;
        logind.look(&session).await?;
        logind.inhibitor().await.map(drop)
    });
    tried.map_or_else(Silent::into, |()| Watching::All)
}

/// What logind says that matters here.
enum Said {
    Sleeps,
    Wakes,
    Locks,
    /// Something of the session: look.
    Changed,
    Ends,
}

struct Logind {
    bus: Connection,
    /// Whose messages count. (Any program on the bus may send one that looks the same.)
    is: OwnedUniqueName,
    messages: MessageStream,
}

impl Logind {
    /// At the socket `bus`, which has to be `owner`'s.
    async fn find(bus: &str, owner: u32) -> Heard<Logind> {
        const NO_BUS: &str = "this system has no D-Bus, which would say when it sleeps and when you lock it";
        const NO_LOGIND: &str = "this system has no logind, which would say when it sleeps and when you lock it";
        if std::fs::metadata(bus).is_ok_and(|socket| socket.uid() != owner) {
            return Err(Silent::Failed(format!("{bus} belongs to another user than root, so it is not the system's D-Bus")));
        }
        let connected = connection::Builder::address(&*format!("unix:path={bus}")).method_timeout(ANSWER_WITHIN).build().await;
        let bus = connected.map_err(|e| match e {
            zbus::Error::Connection(e, _) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
                Silent::Nobody(NO_BUS)
            }
            e => e.into(),
        })?;
        let messages = MessageStream::from(&bus);
        let owner = bus.call_method(Some(BUS.0), BUS.1, Some(BUS.2), "GetNameOwner", &LOGIND).await;
        let is: OwnedUniqueName =
            owner.map_err(|e| if refused_as(&e, "NameHasNoOwner") { Silent::Nobody(NO_LOGIND) } else { e.into() })?.body().deserialize()?;
        let logind = Logind { bus, is, messages };
        // (first of all: what is said while the rest is asked must not be missed)
        let of_logind = |rest: &str| format!("type='signal',sender='{}',{rest}", logind.is);
        for rule in [
            of_logind(&format!("path='{}',interface='{}'", MANAGER.0, MANAGER.1)),
            format!("type='signal',sender='{}',member='NameOwnerChanged',arg0='{LOGIND}'", BUS.0),
        ] {
            logind.hear(&rule).await?;
        }
        Ok(logind)
    }

    async fn hear(&self, rule: &str) -> Heard<()> {
        self.bus.call_method(Some(BUS.0), BUS.1, Some(BUS.2), "AddMatch", &rule).await?;
        Ok(())
    }

    async fn ask<B: serde::Serialize + zbus::zvariant::DynamicType>(
        &self,
        (path, interface): (&str, &str),
        what: &str,
        with: &B,
    ) -> zbus::Result<Message> {
        self.bus.call_method(Some(&self.is), path, Some(interface), what, with).await
    }

    async fn property<T: TryFrom<OwnedVariant>>(&self, path: &str, interface: &str, name: &str) -> Heard<T> {
        let answer = self.ask((path, PROPERTIES), "Get", &(interface, name)).await?;
        let value: OwnedVariant = answer.body().deserialize()?;
        value.try_into().map_err(|_| Silent::Failed(format!("logind says something else than expected of {name}")))
    }

    /// The session that this process belongs to, and hear of it from now on.
    async fn session(&self) -> Heard<OwnedObjectPath> {
        let me = std::process::id();
        let session = match self.ask(MANAGER, "GetSessionByPID", &me).await {
            Ok(answer) => answer.body().deserialize()?,
            // A terminal that the desktop started as a service of yours is in no session: then your desktop's counts.
            Err(e) if refused_as(&e, "NoSessionForPID") => {
                let user: OwnedObjectPath = self.ask(MANAGER, "GetUserByPID", &me).await?.body().deserialize()?;
                let answer = self.ask((&user, PROPERTIES), "Get", &(USER, "Display")).await?;
                let display: OwnedVariant = answer.body().deserialize()?;
                let (name, path): (String, OwnedObjectPath) = display.try_into()?;
                if name.is_empty() {
                    return Err(Silent::Failed("logind knows of no desktop of yours".into()));
                }
                path
            }
            Err(e) => return Err(e.into()),
        };
        self.hear(&format!("type='signal',sender='{}',path='{session}'", self.is)).await?;
        Ok(session)
    }

    async fn look(&self, session: &OwnedObjectPath) -> Heard<Session> {
        let locked = self.property(session, SESSION, "LockedHint").await?;
        Ok(Session { locked, in_front: self.property(session, SESSION, "Active").await? })
    }

    /// While this is open, the computer waits a little before it sleeps.
    async fn inhibitor(&self) -> Heard<OwnedFd> {
        let what = ("sleep", "Chatty", "It locks your chats first", "delay");
        Ok(self.ask(MANAGER, "Inhibit", &what).await?.body().deserialize()?)
    }

    async fn next(&mut self, session: &OwnedObjectPath) -> Heard<Said> {
        loop {
            let Some(message) = poll_fn(|cx| Pin::new(&mut self.messages).poll_next(cx)).await else {
                return Err(Silent::Failed("the system's D-Bus has hung up".into()));
            };
            let message = message?;
            let header = message.header();
            let (Some(sender), Some(member)) = (header.sender(), header.member()) else { continue };
            if message.message_type() != Type::Signal {
                continue;
            }
            // (the rule above lets only that of logind through)
            if sender.as_str() == BUS.0 && member.as_str() == "NameOwnerChanged" {
                return Err(Silent::Failed("logind has started anew".into()));
            }
            if *sender != self.is {
                continue;
            }
            let of_session = header.path().is_some_and(|path| path == &**session);
            match member.as_str() {
                "PrepareForSleep" => return Ok(if message.body().deserialize()? { Said::Sleeps } else { Said::Wakes }),
                "SessionRemoved" => {
                    let (_, path): (String, OwnedObjectPath) = message.body().deserialize()?;
                    if path == *session {
                        return Ok(Said::Ends);
                    }
                }
                "Lock" if of_session => return Ok(Said::Locks),
                "PropertiesChanged" if of_session => return Ok(Said::Changed),
                _ => {}
            }
        }
    }
}

/// Whether the other side answered with this error.
fn refused_as(e: &zbus::Error, what: &str) -> bool {
    let name = match e {
        zbus::Error::MethodError(name, ..) => name.to_string(),
        zbus::Error::FDO(e) => zbus::DBusError::name(&**e).to_string(),
        _ => return false,
    };
    name.rsplit('.').next() == Some(what)
}

#[cfg(test)]
mod tests;
