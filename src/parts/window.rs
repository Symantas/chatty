// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The window part, as the part with your keys reaches it, and what it is itself.
//!
//! It has the window and nothing else: no key, no file, no connection. It sees what is on the screen and what you type, your
//! passphrase too, and keeps none of it. What it says is read as a stranger's word, and it can't hold anybody up: what
//! goes to it waits in a [`Glass`], where a newer picture takes the place of an older one.

#[cfg(any(windows, test))]
mod links;
#[cfg(windows)]
pub use links::run;

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use tokio::sync::mpsc;

use super::channel::Channel;
use super::wire::Wire;
use crate::surface::{FromWindow, ToWindow};

/// So much of what you do waits for the part with your keys. After that the window part waits: it may be a stranger's by
/// now, and must not fill that part's memory.
const MOST_HEARD: usize = 256;
/// So many things wait for the window part, besides a picture.
const MOST_WAITING: usize = 16;

/// The window part, as the part with your keys reaches it.
pub trait Glass: Send + Sync {
    /// Hand over, and return at once: it never waits for the window. An error: the window part is gone, or it takes nothing any more.
    fn send(&self, what: ToWindow) -> io::Result<()>;
    /// End the window part: it did not answer. The launcher ends the chat then, too.
    fn end(&self);
}

/// The window, for whoever draws in it.
pub struct Pane {
    pub glass: Arc<dyn Glass>,
    /// What happens in it. None once the window part is gone.
    pub heard: mpsc::Receiver<FromWindow>,
}

/// How it ends if the part with your keys ended it, as it did not answer.
pub const HUNG: u32 = 97;

/// Ends the process of the window part.
pub type Ends = Box<dyn Fn() + Send + Sync>;

/// What waits for the other end of a link, so that nobody has to.
struct Waiting<M>(Mutex<(VecDeque<M>, bool)>, Condvar);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<M> Waiting<M> {
    fn new() -> Waiting<M> {
        Waiting(Mutex::new((VecDeque::new(), false)), Condvar::new())
    }

    /// Nothing goes there any more.
    fn over(&self) {
        *lock(&self.0) = (VecDeque::new(), true); // (what is secret in it wipes itself)
        self.1.notify_all();
    }

    /// Add `what`, once `makes_room` has taken away what it makes needless.
    fn add(&self, what: M, most: usize, makes_room: impl FnOnce(&M, &mut VecDeque<M>)) -> io::Result<()> {
        let mut waiting = lock(&self.0);
        if waiting.1 {
            return Err(ErrorKind::BrokenPipe.into());
        }
        makes_room(&what, &mut waiting.0);
        if waiting.0.len() >= most {
            return Err(ErrorKind::WouldBlock.into());
        }
        waiting.0.push_back(what);
        self.1.notify_one();
        Ok(())
    }

    /// The next, once there is one. None: it is over.
    fn next(&self) -> Option<M> {
        let mut waiting = lock(&self.0);
        loop {
            if waiting.1 {
                return None;
            }
            match waiting.0.pop_front() {
                Some(next) => return Some(next),
                None => waiting = self.1.wait(waiting).unwrap_or_else(|e| e.into_inner()),
            }
        }
    }
}

#[cfg(any(windows, test))]
impl<M> Waiting<M> {
    fn is_over(&self) -> bool {
        lock(&self.0).1
    }

    /// The next, if there is one now.
    fn at_once(&self) -> Option<M> {
        lock(&self.0).0.pop_front()
    }
}

impl<M: Wire + Send + 'static> Waiting<M> {
    /// Send what waits, in a thread of its own, until either end is over.
    fn send_to(self: &Arc<Self>, channel: &Arc<Channel>, thread: &str) -> io::Result<()> {
        let (waiting, channel) = (self.clone(), channel.clone());
        let sends = move || {
            while let Some(what) = waiting.next() {
                if channel.send(&what, None).is_err() {
                    return waiting.over();
                }
            }
        };
        std::thread::Builder::new().name(thread.into()).spawn(sends).map(drop)
    }
}

/// The newest picture is the only one worth drawing, and after a wipe none from before may come.
fn newest(what: &ToWindow, waiting: &mut VecDeque<ToWindow>) {
    match what {
        ToWindow::Show(_) => waiting.retain(|thing| !matches!(thing, ToWindow::Show(_))),
        ToWindow::Wipe => waiting.retain(|thing| !matches!(thing, ToWindow::Show(_) | ToWindow::Wipe | ToWindow::PickFile)),
        _ => {}
    }
}

struct Link {
    waiting: Arc<Waiting<ToWindow>>,
    ends: Ends,
}

impl Glass for Link {
    fn send(&self, what: ToWindow) -> io::Result<()> {
        self.waiting.add(what, MOST_WAITING, newest)
    }

    fn end(&self) {
        self.waiting.over();
        (self.ends)();
    }
}

/// The pane at the other end of `channel`, whose process `ends` ends.
pub fn pane(channel: Channel, ends: Ends) -> io::Result<Pane> {
    let (tell, heard) = mpsc::channel(MOST_HEARD);
    let (channel, waiting) = (Arc::new(channel), Arc::new(Waiting::new()));
    waiting.send_to(&channel, "to-window")?;
    let hears = waiting.clone();
    std::thread::Builder::new().name("from-window".into()).spawn(move || {
        // (when it ends, or says what no Chatty says, nothing more is heard of it)
        while let Ok(Some((what, _))) = channel.receive::<FromWindow>() {
            if tell.blocking_send(what).is_err() {
                break;
            }
        }
        hears.over();
    })?;
    Ok(Pane { glass: Arc::new(Link { waiting, ends }), heard })
}

#[cfg(test)]
mod tests {
    use super::super::channel;
    use super::*;
    use crate::surface::{Picture, Shape};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    pub(super) fn picture(number: u32) -> ToWindow {
        // (large enough that a few of them fill the link)
        let shapes = vec![Shape::Cursor { x: 0, y: 0, height: 0 }; crate::surface::MAX_SHAPES];
        ToWindow::Show(Picture { number, shapes, ..Picture::default() })
    }

    #[test]
    fn a_window_that_hangs_holds_nobody_up_and_gets_the_newest_picture_and_the_wipe() {
        let (ours, theirs) = channel::pair().unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        let (ends, theirs) = (ended.clone(), Mutex::new(Some(theirs)));
        let theirs = Arc::new(theirs);
        let taken = theirs.clone();
        let pane = pane(
            ours,
            Box::new(move || {
                ends.store(true, Ordering::SeqCst);
                drop(lock(&taken).take());
            }),
        )
        .unwrap();
        let began = Instant::now();
        for number in 0..500 {
            pane.glass.send(picture(number)).unwrap();
        }
        assert!(began.elapsed() < Duration::from_secs(10), "it waited for the window");
        // It goes on: what was on its way comes, then the newest, and none twice.
        let next = || lock(&theirs).as_ref().unwrap().receive::<ToWindow>().unwrap().unwrap().0;
        let mut last = None;
        while last != Some(499) {
            let ToWindow::Show(Picture { number, .. }) = next() else { panic!("no picture") };
            assert!(last.is_none_or(|last| number > last));
            last = Some(number);
        }
        // Nothing that waited is shown after a wipe.
        for number in 500..600 {
            pane.glass.send(picture(number)).unwrap();
        }
        pane.glass.send(ToWindow::Wipe).unwrap();
        let mut shown = 0;
        while let ToWindow::Show(_) = next() {
            shown += 1;
        }
        assert!(shown < 99, "{shown} pictures came before the wipe");
        pane.glass.send(ToWindow::Alive).unwrap();
        assert_eq!(next(), ToWindow::Alive);
        // Ended by force: that is heard, and nothing more goes there.
        pane.glass.end();
        assert!(ended.load(Ordering::SeqCst) && pane.glass.send(ToWindow::Alive).is_err());
        let mut heard = pane.heard;
        assert_eq!(heard.blocking_recv(), None);
    }

    #[test]
    fn a_window_that_never_stops_talking_waits_and_one_that_talks_nonsense_is_heard_no_more() {
        let (ours, theirs) = channel::pair().unwrap();
        let mut pane = pane(ours, Box::new(|| {})).unwrap();
        let talks = std::thread::spawn(move || {
            for number in 0..100_000 {
                theirs.send(&FromWindow::Shown(number), None).unwrap();
            }
            // (no window says this)
            theirs.send(&super::super::wire::StartAsks::Profile { name: "work".into(), new: true }, None).unwrap();
            theirs
        });
        for number in 0..100_000 {
            assert!(pane.heard.len() <= MOST_HEARD);
            assert_eq!(pane.heard.blocking_recv(), Some(FromWindow::Shown(number)));
        }
        assert_eq!(pane.heard.blocking_recv(), None);
        let _theirs = talks.join().unwrap();
        let since = Instant::now();
        while pane.glass.send(ToWindow::Alive).is_ok() {
            assert!(since.elapsed() < Duration::from_secs(30), "it is still spoken to");
            std::thread::yield_now();
        }
    }
}
