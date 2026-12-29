// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The window at the other end: one picture on its way at a time, and a wipe that has to be answered.

use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

#[cfg(any(target_os = "linux", windows))]
pub use crate::parts::window::{Glass, Pane};
#[cfg(not(any(target_os = "linux", windows)))]
pub use nowhere::{Glass, Pane};

use crate::surface::{FromWindow, Picture, ToWindow};

/// There is no window here.
#[cfg(not(any(target_os = "linux", windows)))]
mod nowhere {
    use super::*;

    pub trait Glass: Send + Sync {
        fn send(&self, what: ToWindow) -> io::Result<()>;
        fn end(&self);
    }

    pub struct Pane {
        pub glass: Arc<dyn Glass>,
        pub heard: mpsc::Receiver<FromWindow>,
    }
}

/// How long the window may take to forget what it showed, before it is ended.
pub const WIPED_WITHIN: Duration = Duration::from_secs(1);
/// A picture that is not on the screen after this long keeps the next one waiting no more.
const SHOWN_WITHIN: Duration = Duration::from_secs(1);

/// The window between two that draw in it: from the pages at the start to the chat, and at the end to what went wrong.
static KEPT: Mutex<Option<Window>> = Mutex::new(None);

/// Leave the window for who draws in it next.
pub fn leave(window: Window) {
    *KEPT.lock().unwrap_or_else(|e| e.into_inner()) = Some(window);
}

/// The window, where Chatty has one of its own: as it was left, or new. Once, until it is left again.
pub fn open() -> Option<Window> {
    let kept = KEPT.lock().unwrap_or_else(|e| e.into_inner()).take();
    kept.or_else(|| new_pane().map(Window::new))
}

/// From the launcher, once.
fn new_pane() -> Option<Pane> {
    #[cfg(any(target_os = "linux", windows))]
    return crate::parts::take_window();
    #[cfg(not(any(target_os = "linux", windows)))]
    None
}

pub struct Window {
    glass: Arc<dyn Glass>,
    heard: mpsc::Receiver<FromWindow>,
    size: (u16, u16),
    number: u32,
    /// The picture on its way, and since when.
    on_its_way: Option<(u32, Instant)>,
    /// What was sent last, so that the same is not sent again. (It wipes itself.)
    last: Option<Picture>,
    /// Another picture waits for that.
    waits: bool,
    /// Since when it is to wipe.
    wiping: Option<Instant>,
}

impl Window {
    pub fn new(pane: Pane) -> Window {
        Window { glass: pane.glass, heard: pane.heard, size: (0, 0), number: 0, on_its_way: None, last: None, waits: false, wiping: None }
    }

    pub fn size(&self) -> (u16, u16) {
        super::fair(self.size)
    }

    /// Whether a picture could be shown now. If not, look again after the next thing that happens, or at [`Window::next_try`].
    /// Until a wipe is answered there is none: so whatever comes after a wipe, nothing from before it is left.
    pub fn ready(&mut self) -> bool {
        if self.wiping.is_some() {
            return false;
        }
        let busy = self.on_its_way.is_some_and(|(_, since)| since.elapsed() < SHOWN_WITHIN);
        self.waits = busy;
        !busy && self.size != (0, 0)
    }

    pub fn show(&mut self, mut picture: Picture) -> io::Result<()> {
        picture.number = self.number;
        if self.last.as_ref() == Some(&picture) {
            return Ok(());
        }
        self.number = self.number.wrapping_add(1);
        picture.number = self.number;
        self.last = Some(picture.clone());
        self.on_its_way = Some((self.number, Instant::now()));
        match self.glass.send(ToWindow::Show(picture)) {
            // It was not taken: the same one goes again at the next try.
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                self.last = None;
                Ok(())
            }
            sent => sent,
        }
    }

    /// Everything that was shown is to go, from the screen and from memory.
    pub fn wipe(&mut self) -> io::Result<()> {
        (self.last, self.on_its_way) = (None, None);
        if self.wiping.is_some() {
            return Ok(()); // nothing was shown since that one was sent
        }
        self.wiping = Some(Instant::now());
        self.send(ToWindow::Wipe)
    }

    pub fn is_wiped(&self) -> bool {
        self.wiping.is_none()
    }

    /// When the window has to have answered.
    pub fn deadline(&self) -> Option<Instant> {
        self.wiping.map(|since| since + WIPED_WITHIN)
    }

    /// When the picture that waits is sent, whether the one before is shown or not.
    pub fn next_try(&self) -> Option<Instant> {
        self.on_its_way.filter(|_| self.waits).map(|(_, since)| since + SHOWN_WITHIN)
    }

    pub fn send(&self, what: ToWindow) -> io::Result<()> {
        match self.glass.send(what) {
            // It takes nothing just now. What must not be lost has a deadline of its own.
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
            sent => sent,
        }
    }

    pub fn end(&self) {
        self.glass.end();
    }

    /// What happened there. None: the window is gone.
    pub async fn next(&mut self) -> Option<FromWindow> {
        let what = self.heard.recv().await?;
        self.note(&what);
        Some(what)
    }

    /// The next thing, if it has happened already.
    pub fn at_once(&mut self) -> Option<FromWindow> {
        let what = self.heard.try_recv().ok()?;
        self.note(&what);
        Some(what)
    }

    fn note(&mut self, what: &FromWindow) {
        match what {
            FromWindow::Size { width, height } => self.size = (*width, *height),
            FromWindow::Shown(number) if self.on_its_way.is_some_and(|(sent, _)| sent == *number) => self.on_its_way = None,
            FromWindow::Wiped => self.wiping = None,
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A window that notes what it is sent, and does as it is told.
    #[derive(Default)]
    pub(crate) struct Seen {
        pub sent: Mutex<Vec<ToWindow>>,
        pub ended: std::sync::atomic::AtomicBool,
    }

    impl Glass for Seen {
        fn send(&self, what: ToWindow) -> io::Result<()> {
            self.sent.lock().unwrap().push(what);
            Ok(())
        }
        fn end(&self) {
            self.ended.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Seen {
        /// The newest picture.
        pub fn picture(&self) -> Option<Picture> {
            let sent = self.sent.lock().unwrap();
            sent.iter().rev().find_map(|what| if let ToWindow::Show(picture) = what { Some(picture.clone()) } else { None })
        }
    }

    /// A window of this size, what it is sent, and what happens in it.
    pub(crate) fn window(size: (u16, u16)) -> (Window, Arc<Seen>, mpsc::Sender<FromWindow>) {
        let seen = Arc::new(Seen::default());
        let (happens, heard) = mpsc::channel(256);
        let mut window = Window::new(Pane { glass: seen.clone(), heard });
        window.size = size;
        (window, seen, happens)
    }

    fn picture(width: u16) -> Picture {
        Picture { width, height: 1, ..Picture::default() }
    }

    #[test]
    fn one_picture_is_on_its_way_and_none_until_a_wipe_is_answered() {
        let (mut window, seen, happens) = window((9, 1));
        assert!(window.ready());
        window.show(picture(9)).unwrap();
        assert!(!window.ready() && window.next_try().is_some(), "it is not on the screen yet");
        happens.try_send(FromWindow::Shown(7)).unwrap();
        window.at_once();
        assert!(!window.ready(), "that is another one");
        happens.try_send(FromWindow::Shown(1)).unwrap();
        window.at_once();
        assert!(window.ready());
        window.show(picture(9)).unwrap();
        assert_eq!(seen.sent.lock().unwrap().len(), 1, "the same is not sent again");
        window.show(picture(8)).unwrap();
        window.wipe().unwrap();
        let deadline = window.deadline().unwrap();
        window.wipe().unwrap();
        assert!(!window.ready() && !window.is_wiped() && window.deadline() == Some(deadline), "a second one gives no more time");
        happens.try_send(FromWindow::Wiped).unwrap();
        window.at_once();
        assert!(window.ready() && window.is_wiped());
        window.show(picture(8)).unwrap();
        assert!(matches!(seen.sent.lock().unwrap()[..], [ToWindow::Show(_), ToWindow::Show(_), ToWindow::Wipe, ToWindow::Show(_)]));
    }

    #[test]
    fn a_picture_that_was_not_taken_goes_again() {
        /// Takes nothing the first time.
        #[derive(Default)]
        struct Full(Mutex<Vec<ToWindow>>, std::sync::atomic::AtomicBool);
        impl Glass for Full {
            fn send(&self, what: ToWindow) -> io::Result<()> {
                if !self.1.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return Err(ErrorKind::WouldBlock.into());
                }
                self.0.lock().unwrap().push(what);
                Ok(())
            }
            fn end(&self) {}
        }
        let glass = Arc::new(Full::default());
        let (_happens, heard) = mpsc::channel(1);
        let mut window = Window::new(Pane { glass: glass.clone(), heard });
        window.size = (9, 1);
        let picture = || Picture { width: 9, height: 1, ..Picture::default() };
        window.show(picture()).unwrap();
        assert!(!window.ready() && window.next_try().is_some(), "not at once");
        window.show(picture()).unwrap();
        assert!(matches!(glass.0.lock().unwrap()[..], [ToWindow::Show(_)]));
    }
}
