// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A chat on Linux and Windows is several processes, so that a mistake in one is not worth what the others have:
//!
//! | Part | Does | Never has |
//! | --- | --- | --- |
//! | launcher | is the starter: starts the others, and opens connections to Chatty's own Tor for the network part, and files that you send for the one that reads them. On Windows it makes and names the ones that you get, too. Also all else that the key holder may not: it starts Tor, reads the clipboard, and erases. On Linux it asks the keyring and looks at your other programs, too | your keys, passphrase and messages |
//! | key holder | is Chatty itself: your keys, sessions and the window | a connection of its own to anyone |
//! | network | speaks to Tor and to whoever dials you: SOCKS, TLS, and all of your inbox | keys that open messages, or a file |
//! | files | reads the files that you send, cleans your photos, and saves what you get | keys, a connection, or any file but these |
//!
//! They are made before you type a passphrase, so nothing of yours was ever in the others' memory, and
//! have one link ([`channel`]) for each two that speak to each other. What goes over it is in [`wire`],
//! and is read as if a stranger sent it: the network part is there to be broken into, not the key holder.
//!
//! A connection to a friend is a stream between the network part and the key holder, with what binds a
//! login to it. The login and the messages in it are the same as ever: the key holder does them, and the
//! network part sees what a relay would. It holds the key of your inbox's certificate, but can't sign as
//! you: for each visitor it asks the key holder, which signs only that this is your inbox.
//!
//! On Linux the key holder limits itself once the chat is set up ([`launcher::Launcher::begin`]). What it needs from
//! outside is then on a fixed list, and the launcher decides what each means: the key holder never names a program, and
//! names a file only to send it. (On Windows it can start no program by itself then, but nothing outside its code keeps it from
//! files, connections and having another program start one.)
//!
//! Only a chat has these parts. Elsewhere, and in a build for debugging, all of it is one process.

#[cfg(target_os = "linux")]
pub mod channel;
#[cfg(windows)]
#[path = "parts/channel_windows.rs"]
pub mod channel;
#[cfg(any(target_os = "linux", windows))]
pub mod files;
#[cfg(any(target_os = "linux", windows))]
pub mod launcher;
#[cfg(any(target_os = "linux", windows))]
pub mod network;
#[cfg(windows)]
pub mod start;
pub mod wire;

#[cfg(any(target_os = "linux", windows))]
pub use mine::{give, take, take_locks, Ended, Others, Over};
#[cfg(any(target_os = "linux", windows))]
use mine::{FILES_ENDED, FILES_SILENT};

/// A part that does not answer is asked again after this long,
#[cfg(any(target_os = "linux", windows))]
pub const TRY: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 500 } else { 4000 });
/// and so many times. Then it stands still, and the chat ends.
#[cfg(any(target_os = "linux", windows))]
pub const TRIES: u32 = 6;

/// The key holder's ends of its links.
#[cfg(any(target_os = "linux", windows))]
mod mine {
    use super::{channel::Channel, launcher::Launcher};
    use std::sync::{Arc, Mutex};
    use tokio::sync::watch;

    pub const FILES_ENDED: &str = "the part of Chatty that handles files has ended";
    pub const FILES_SILENT: &str = "the part of Chatty that handles files does nothing any more, as if another program had stopped it";

    /// Why a chat can't go on: words, once there is a reason.
    pub type Ended = Option<&'static str>;

    /// Whether a part has ended or stands still, so that the chat is over.
    #[derive(Clone)]
    pub struct Over(Arc<watch::Sender<Ended>>);

    impl Default for Over {
        fn default() -> Over {
            Over(Arc::new(watch::channel(None).0))
        }
    }

    impl Over {
        /// It is. The first reason counts.
        pub fn because(&self, why: &'static str) {
            self.0.send_if_modified(|because| {
                let first = because.is_none();
                because.get_or_insert(why);
                first
            });
        }

        pub fn is_over(&self) -> bool {
            self.0.borrow().is_some()
        }

        /// Wait until it is, and why.
        pub async fn wait(&self) -> &'static str {
            let mut over = self.0.subscribe();
            let why = over.wait_for(|why| why.is_some()).await;
            why.ok().and_then(|why| *why).unwrap_or("a part of Chatty has ended")
        }

        /// Ask now and then, in a thread of its own, as that waits. It ends with the chat.
        pub fn watch(&self, thread: &str, silent: &'static str, alive: impl Fn() -> bool + Send + 'static) -> Result<(), String> {
            let over = self.clone();
            let asks = move || {
                while alive() {
                    std::thread::sleep(super::channel::TRY);
                    if over.is_over() {
                        return;
                    }
                }
                over.because(silent);
            };
            std::thread::Builder::new().name(thread.into()).spawn(asks).map(drop).map_err(|e| e.to_string())
        }
    }

    /// The other parts, as the key holder reaches them.
    pub struct Others {
        pub launcher: Launcher,
        pub network: Channel,
        pub files: [Channel; super::files::LINKS],
    }

    static OTHERS: Mutex<Option<Others>> = Mutex::new(None);

    /// For the starter, in the key holder.
    pub fn give(others: Others) {
        *OTHERS.lock().unwrap_or_else(|e| e.into_inner()) = Some(others);
    }

    /// The other parts, for the one chat that they are there for. None if the starter made none.
    pub fn take() -> Option<Others> {
        OTHERS.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Where the launcher says that Chatty is to lock, before the chat [takes](take) the rest: the window is there first.
    pub fn take_locks() -> Option<Channel> {
        OTHERS.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.launcher.take_locks()
    }
}
