// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The window part's own side: its two links, where nothing makes the window wait.

use std::io;
use std::sync::{Arc, Mutex};

use super::super::channel::Channel;
use super::super::wire::{WindowAsks, WindowGets};
use super::{lock, newest, Waiting};
use crate::surface::{desk, FromWindow, Pointer, ToWindow};

/// So much of what you do waits for the part with your keys, which hardly ever is so slow.
const MOST_DONE: usize = 4096;
/// Files that you drop, and what you say about them.
const MOST_ASKED: usize = 64;

type Wake = Box<dyn Fn() + Send + Sync>;

/// The links of the window part. Nothing here waits.
struct Links {
    to_key_holder: Arc<Waiting<FromWindow>>,
    from_key_holder: Arc<Waiting<ToWindow>>,
    to_launcher: Arc<Waiting<WindowAsks>>,
    from_launcher: Arc<Waiting<WindowGets>>,
    wake: Arc<Mutex<Option<Wake>>>,
    /// The number of the launcher's process, which opens Windows' dialogs. 0: it is not known.
    #[cfg_attr(not(windows), allow(dead_code))]
    asks_you: u32,
}

fn wake(who: &Mutex<Option<Wake>>) {
    if let Some(wake) = &*lock(who) {
        wake();
    }
}

impl Links {
    fn new(key_holder: Channel, launcher: Channel, asks_you: u32) -> io::Result<Links> {
        let (key_holder, launcher) = (Arc::new(key_holder), Arc::new(launcher));
        let links = Links {
            to_key_holder: Arc::new(Waiting::new()),
            from_key_holder: Arc::new(Waiting::new()),
            to_launcher: Arc::new(Waiting::new()),
            from_launcher: Arc::new(Waiting::new()),
            wake: Arc::default(),
            asks_you,
        };
        links.to_key_holder.send_to(&key_holder, "to-key-holder")?;
        links.to_launcher.send_to(&launcher, "to-launcher")?;
        let thread = |name: &str| std::thread::Builder::new().name(name.into());
        let (says, hears, wakes) = (links.to_key_holder.clone(), links.from_key_holder.clone(), links.wake.clone());
        thread("from-key-holder").spawn(move || {
            while let Ok(Some((what, _))) = key_holder.receive::<ToWindow>() {
                if hears.add(what, MOST_DONE, newest).is_err() {
                    break;
                }
                wake(&wakes);
            }
            // Nothing of the chat stays to be seen. The launcher says what comes now: why it ended, or it ends this part too.
            says.over();
            let _ = hears.add(ToWindow::Wipe, usize::MAX, newest);
            wake(&wakes);
        })?;
        let (hears, wakes) = (links.from_launcher.clone(), links.wake.clone());
        thread("from-launcher").spawn(move || {
            while let Ok(Some((what, _))) = launcher.receive::<WindowGets>() {
                if hears.add(what, MOST_ASKED, |_, _| {}).is_err() {
                    break;
                }
                wake(&wakes);
            }
            hears.over();
            wake(&wakes);
        })?;
        Ok(links)
    }
}

impl desk::Link for Links {
    fn send(&self, what: FromWindow) -> io::Result<()> {
        // Where the pointer was before, or how large the window, is of no use once it is known better.
        self.to_key_holder.add(what, MOST_DONE, |what, waiting| {
            let moved = |what: &FromWindow| matches!(what, FromWindow::Pointer { what: Pointer::Moved, .. });
            let sized = |what: &FromWindow| matches!(what, FromWindow::Size { .. });
            if waiting.back().is_some_and(|last| moved(what) && moved(last) || sized(what) && sized(last)) {
                waiting.pop_back();
            }
        })
    }

    fn next(&self) -> Option<ToWindow> {
        self.from_key_holder.at_once()
    }

    fn ask(&self, what: WindowAsks) -> io::Result<()> {
        // What this leads to may be a dialog or a question of Windows'. It comes to the front only if the program that is there agrees:
        // so the launcher may, and it names the one process that it opens it with. No other program gets anything by that.
        #[cfg(windows)]
        if matches!(what, WindowAsks::Pick | WindowAsks::Dropped { .. } | WindowAsks::Used) {
            crate::parts::launcher::dialog::may_come_to_front(self.asks_you);
        }
        self.to_launcher.add(what, MOST_ASKED, |what, waiting| {
            if *what == WindowAsks::Used && waiting.back() == Some(what) {
                waiting.pop_back();
            }
        })
    }

    fn told(&self) -> Option<WindowGets> {
        self.from_launcher.at_once()
    }

    /// The launcher is gone. (Once only the part with your keys is, the launcher has the last word.)
    fn is_over(&self) -> bool {
        self.from_launcher.is_over()
    }

    fn wake_with(&self, wakes: Wake) {
        *lock(&self.wake) = Some(wakes);
        wake(&self.wake); // (something may have come before)
    }
}

/// Be the window part, until the window is closed and the part with your keys has heard that.
#[cfg(windows)]
pub fn run(key_holder: Channel, launcher: Channel, launchers_id: u32) -> io::Result<()> {
    let links = Arc::new(Links::new(key_holder, launcher, launchers_id)?);
    crate::surface::windows::run(links.clone())?;
    // (What was said last may still be on its way: whoever ends takes that along. The launcher ends this part in any case.)
    let closed = std::time::Instant::now();
    while !links.to_key_holder.is_over() && closed.elapsed() < STAYS {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

/// So long at most.
#[cfg(windows)]
const STAYS: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::super::tests::picture;
    use super::*;
    use crate::parts::channel;
    use crate::surface::Picture;
    use std::time::Duration;

    /// The window part's own side: what comes wakes it, a stale picture never does, and the chat's end leaves nothing to see.
    #[test]
    fn the_window_part_hears_both_and_shows_nothing_once_the_chat_has_ended() {
        use desk::Link as _;
        let ((key_holder, its), (launcher, own)) = (channel::pair().unwrap(), channel::pair().unwrap());
        launcher.send(&WindowGets::Nothing, None).unwrap();
        let links = Links::new(its, own, 0).unwrap();
        let (tell, woken) = std::sync::mpsc::channel();
        links.wake_with(Box::new(move || tell.send(()).unwrap_or_default()));
        let until = |done: &dyn Fn() -> bool| {
            while !done() {
                woken.recv_timeout(Duration::from_secs(30)).expect("nobody woke it");
            }
        };
        until(&|| links.told() == Some(WindowGets::Nothing));
        for number in 0..50 {
            key_holder.send(&picture(number), None).unwrap();
        }
        let seen = std::cell::Cell::new(None);
        until(&|| {
            while let Some(ToWindow::Show(Picture { number, .. })) = links.next() {
                assert!(seen.get().is_none_or(|last| number > last));
                seen.set(Some(number));
            }
            seen.get() == Some(49)
        });
        links.send(FromWindow::Front(true)).unwrap();
        assert_eq!(key_holder.receive::<FromWindow>().unwrap().unwrap().0, FromWindow::Front(true));
        links.ask(WindowAsks::Leave { id: 3 }).unwrap();
        assert_eq!(launcher.receive::<WindowAsks>().unwrap().unwrap().0, WindowAsks::Leave { id: 3 });

        key_holder.send(&picture(50), None).unwrap();
        drop(key_holder);
        // (whether that one was seen or not, the last word is to forget it)
        let last = std::cell::Cell::new(false);
        until(&|| {
            while let Some(what) = links.next() {
                last.set(what == ToWindow::Wipe);
            }
            last.get()
        });
        assert!(!links.is_over() && links.send(FromWindow::Closed).is_err(), "the launcher has the last word");
        launcher.send(&WindowGets::Over { why: "it ended".into() }, None).unwrap();
        until(&|| links.told() == Some(WindowGets::Over { why: "it ended".into() }));
        drop(launcher);
        until(&|| links.is_over());
    }

    #[test]
    fn a_key_holder_that_is_slow_hears_every_key_and_only_the_last_place_of_the_pointer() {
        use desk::Link as _;
        let ((key_holder, its), (_launcher, own)) = (channel::pair().unwrap(), channel::pair().unwrap());
        let links = Links::new(its, own, 0).unwrap();
        let moved = |x| FromWindow::Pointer { what: Pointer::Moved, x, y: 0 };
        for x in 0..30_000 {
            links.send(moved(x)).unwrap();
        }
        links.send(FromWindow::Closed).unwrap();
        let mut last = -1;
        loop {
            match key_holder.receive::<FromWindow>().unwrap().unwrap().0 {
                FromWindow::Pointer { x, .. } => {
                    assert!(x > last);
                    last = x;
                }
                FromWindow::Closed => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(last, 29_999);
    }
}
