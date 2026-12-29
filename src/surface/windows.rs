// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty's own window on Windows.
//!
//! What happens in it goes to a [`Desk`], which says what to do. Here it is only carried out. Only one window is open in a
//! process, on the thread that called [`run`].
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::io::{self, Error};
use std::mem::{size_of, transmute, zeroed};
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use secret_input::{KeyCode, KeyEvent, KeyModifiers};
use windows_sys::core::{s, w, BOOL, HRESULT};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_CLASS_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GdiFlush, GetMonitorInfoW, InvalidateRect, MonitorFromWindow, ScreenToClient, SetDIBitsToDevice, UpdateWindow,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::Ime::GCS_RESULTSTR;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, GetKeyboardLayout, ReleaseCapture, SetCapture, ToUnicodeEx, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_CONTROL,
    VK_MENU, VK_SHIFT, VK_SPACE,
};
use windows_sys::Win32::UI::Shell::{DragAcceptFiles, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::Zeroizing;

use super::desk::{Desk, Does, Happens, Link};
use super::draw::{Painter, Spot};
use super::{FromWindow, Pointer, ToWindow};
use crate::parts::wire::{WindowGets, MAX_SIDE};

pub mod clipboard;
mod ime;
mod keys;
pub mod letters;
mod memory;
mod source;
#[cfg(test)]
mod tests;

/// The size of the window in points, without its frame: at first, for a page alone, until that says how high it is.
const FIRST: (i32, i32) = (crate::ui::theme::WINDOW_ALONE, 420);
/// Once it shows the chats, until you change it.
const LARGE: (i32, i32) = (880, 600);
/// The least that it can have, with a page alone and with the chats.
const LEAST: [(i32, i32); 2] = [(320, 240), (560, 420)];
/// The most that is taken from a link before the window looks at anything else again.
const AT_ONCE: usize = 64;
/// The number of the window's one timer.
const TIMER: usize = 1;
/// Where the mouse is said to be when it is nowhere in the window.
const NOWHERE: (i16, i16) = (i16::MIN, i16::MIN);
/// The mouse left the window. (windows-sys has it among what is for buttons and lists.)
const WM_MOUSELEAVE: u32 = 0x2a3;

/// How long what was copied stays on the clipboard, and when to try again if another program holds it then.
const TAKE_BACK_AFTER: Duration = Duration::from_secs(5 * 60);
const TAKE_BACK_AGAIN: Duration = Duration::from_secs(5);
/// One key gives no more letters than this.
const MOST_LETTERS: usize = 8;
/// If another part is gone, the launcher has this long to say why.
const SAY_WHY: Duration = Duration::from_secs(3);
/// The most text that is taken from the clipboard at all, in bytes. (The desk says so if it is too much to paste.)
const MOST_PASTED: usize = 16 << 20;

/// The window that this thread has open.
///
/// Many of Windows' functions call [`window`] again before they return. So none is called while one of these is borrowed.
/// (But for those that put pixels on the screen or make letters: they call nobody.)
struct Open {
    desk: RefCell<Desk>,
    painter: RefCell<Painter>,
    letters: RefCell<letters::System>,
    link: Arc<dyn Link>,
    /// Something came over the link, and the window was told, but has not looked yet.
    came: Arc<AtomicBool>,
    copied: Cell<clipboard::Copied>,
    /// When what was copied is to be taken back.
    take_back: Cell<Option<Instant>>,
    /// What is still to be done, in this order.
    to_do: RefCell<VecDeque<Does>>,
    /// Whether that is being done: then what comes meanwhile adds to it, and doesn't start on its own.
    /// It stays so once the window is gone.
    acting: Cell<bool>,
    front: Cell<bool>,
    /// How long the cursor is on, and off. None: it never blinks.
    blink: Option<Duration>,
    lit: Cell<bool>,
    /// When it changes. None: the window is not in front.
    blinks: Cell<Option<Instant>>,
    /// The launcher said that Chatty has ended, so the window stays until the person closes it.
    over: Cell<bool>,
    /// Another part is gone. At this time the window goes, too.
    gone: Cell<Option<Instant>>,
    /// When the timer rings.
    rings: Cell<Option<Instant>>,
    /// Pixels and dots per inch, as the desk knows them.
    size: Cell<(i32, i32, u32)>,
    /// What the last picture wants, and the one that the window has its size for: see [`Picture::alone`].
    ///
    /// [`Picture::alone`]: crate::surface::Picture::alone
    wants: Cell<Option<u16>>,
    fits: Cell<Option<u16>>,
    /// The size that the window had when it last showed the chats, in points.
    large: Cell<(i32, i32)>,
    /// The key that is looked at now is a person's: what [`source::own`] said of it.
    passed: Cell<Option<bool>>,
    /// The keys that a wipe leaves, while it takes away the others.
    kept: RefCell<Option<Vec<Happens>>>,
    /// The first half of a letter that comes in two.
    half: Cell<Option<u16>>,
    /// What the wheel turned besides whole points.
    wheel: Cell<i32>,
    /// Whether the left button is down, since it was pressed in the window.
    pressed: Cell<bool>,
    /// Whether Windows will say when the mouse leaves the window.
    watched: Cell<bool>,
}

thread_local! {
    static OPEN: RefCell<Option<Rc<Open>>> = const { RefCell::new(None) };
}

/// Open the window, and stay until it is closed.
pub fn run(link: Arc<dyn Link>) -> io::Result<()> {
    // SAFETY: called before this process has any window. It may fail, if the program's manifest says it already.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    // SAFETY: a plain call.
    let blink = match unsafe { GetCaretBlinkTime() } {
        0 | INFINITE => None,
        milliseconds => Some(Duration::from_millis(milliseconds.into())),
    };
    let open = Rc::new(Open {
        desk: RefCell::default(),
        painter: RefCell::default(),
        letters: RefCell::default(),
        link,
        came: Arc::default(),
        copied: Cell::default(),
        take_back: Cell::default(),
        to_do: RefCell::default(),
        acting: Cell::default(),
        front: Cell::default(),
        blink,
        lit: Cell::new(true),
        blinks: Cell::default(),
        over: Cell::default(),
        gone: Cell::default(),
        rings: Cell::default(),
        size: Cell::default(),
        wants: Cell::new(Some(FIRST.1 as u16)),
        fits: Cell::new(Some(FIRST.1 as u16)),
        large: Cell::new(LARGE),
        passed: Cell::default(),
        kept: RefCell::default(),
        half: Cell::default(),
        wheel: Cell::default(),
        pressed: Cell::default(),
        watched: Cell::default(),
    });
    OPEN.set(Some(open.clone()));
    let ended = open.run();
    OPEN.set(None);
    ended
}

impl Open {
    fn run(&self) -> io::Result<()> {
        let window = make()?;
        place_seen(window, FIRST, false);
        // (before anything else is told: showing the window says that it is in front)
        self.resized(window);
        // SAFETY: the window is ours, made just now on this thread.
        let hidden = unsafe {
            DragAcceptFiles(window, 1);
            SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) != 0 || SetWindowDisplayAffinity(window, WDA_MONITOR) != 0
        };
        if !hidden {
            self.warn("This Windows can't keep Chatty's window out of screenshots.");
        }
        dark_title(window);
        // SAFETY: as above.
        unsafe {
            ShowWindow(window, SW_SHOWNORMAL);
            SetForegroundWindow(window);
        }
        self.act(window);
        let (came, number) = (self.came.clone(), window as isize);
        let wake = move || {
            if !came.swap(true, Ordering::SeqCst) {
                // SAFETY: plain numbers. If the window is gone, nothing happens.
                unsafe { PostMessageW(number as HWND, WM_APP, 0, 0) };
            }
        };
        wake(); // (for what came before now)
        self.link.wake_with(Box::new(wake));
        // SAFETY: a message is plain numbers and pointers, filled in by GetMessageW before it is used. The window is ours.
        unsafe {
            let mut message: MSG = zeroed();
            loop {
                match GetMessageW(&mut message, null_mut(), 0, 0) {
                    0 => return Ok(()),
                    -1 => {
                        let error = Error::last_os_error();
                        self.acting.set(true);
                        DestroyWindow(window);
                        return Err(error);
                    }
                    _ if is_made_up(window, &message) => {}
                    _ if message.hwnd == window && matches!(message.message, WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP) => {
                        // (asked first: Windows knows it only until it is asked for another message)
                        let Some(own) = source::own() else { continue };
                        let letters = letters_of(window, &message);
                        self.passed.set(Some(own));
                        DispatchMessageW(&message);
                        self.passed.set(None);
                        letters.iter().take_while(|unit| **unit != 0).for_each(|unit| self.typed(*unit));
                        self.act(window);
                    }
                    _ => {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
            }
        }
    }

    /// This happened, just now. [`Open::act`] does what the desk says to it.
    fn happens(&self, what: Happens) {
        let does = self.desk.borrow_mut().happens(what, Instant::now());
        self.to_do.borrow_mut().extend(does);
    }

    /// Something of this window's own to know.
    fn warn(&self, why: &str) {
        self.happens(Happens::Told(WindowGets::Warning { why: why.to_owned() }));
    }

    /// Do all that is to be done, in its order, and all that comes of it.
    fn act(&self, window: HWND) {
        if self.acting.replace(true) {
            return; // the loop below runs already
        }
        loop {
            let next = self.to_do.borrow_mut().pop_front();
            let Some(does) = next else { break };
            if does == Does::End {
                // SAFETY: the window is ours, and used no more.
                unsafe { DestroyWindow(window) };
                return;
            }
            self.carry_out(window, does);
        }
        self.acting.set(false);
        self.set_timer(window);
    }

    fn carry_out(&self, window: HWND, does: Does) {
        match does {
            // (a part that is gone is noticed in `hear`)
            Does::Send(what) => drop(self.link.send(what)),
            Does::Ask(what) => drop(self.link.ask(what)),
            Does::Paint => {
                self.show_cursor(window);
                self.paint_all(window);
                // Told before anything else can happen. What the desk says to it comes next.
                let does = self.desk.borrow_mut().happens(Happens::Painted, Instant::now());
                does.into_iter().rev().for_each(|does| self.to_do.borrow_mut().push_front(does));
            }
            Does::Wipe => {
                self.painter.borrow_mut().wipe();
                self.paint(window, |painter, letters| painter.show(Vec::new(), letters));
                let kept = self.drop_keys(window);
                drop(self.link.send(FromWindow::Wiped));
                kept.into_iter().for_each(|key| self.happens(key));
            }
            Does::Copy(text) => {
                let mut copied = self.copied.take();
                if copied.put(window, &text) {
                    self.take_back.set(Some(Instant::now() + TAKE_BACK_AFTER));
                } else {
                    self.warn("It could not be copied: another program holds the clipboard.");
                }
                self.copied.set(copied);
            }
            Does::End => {} // `act` does it
        }
    }

    /// Put what there is to see now on the screen.
    fn paint_all(&self, window: HWND) {
        let shapes = self.desk.borrow().picture().map(|picture| picture.shapes).unwrap_or_default();
        self.paint(window, |painter, letters| painter.show(shapes, letters));
    }

    /// Change the pixels, and have those that changed on the screen before this returns.
    fn paint(&self, window: HWND, change: impl FnOnce(&mut Painter, &mut letters::System) -> Vec<Spot>) {
        let spots = change(&mut self.painter.borrow_mut(), &mut self.letters.borrow_mut());
        for spot in spots {
            let spot = RECT { left: spot.left, top: spot.top, right: spot.right, bottom: spot.bottom };
            // SAFETY: the window is ours, and the rectangle outlives the call.
            unsafe { InvalidateRect(window, &spot, 0) };
        }
        // SAFETY: the window is ours. It paints at once, in a call of `window` below.
        unsafe {
            UpdateWindow(window);
            GdiFlush();
        }
    }

    /// Have the cursor on, and blink from now. Without the keyboard there is none.
    fn show_cursor(&self, window: HWND) {
        let front = self.front.get();
        self.blinks.set(self.blink.filter(|_| front).map(|blink| Instant::now() + blink));
        self.light(window, front);
    }

    fn light(&self, window: HWND, lit: bool) {
        self.lit.set(lit);
        self.paint(window, |painter, letters| painter.blink(lit, letters));
    }

    /// The timer rang. See to all that was waiting for it.
    fn time(&self, window: HWND) {
        let now = Instant::now();
        let due = |at: &Cell<Option<Instant>>| at.get().is_some_and(|at| at <= now);
        self.happens(Happens::Time);
        if due(&self.blinks) {
            self.blinks.set(self.blink.map(|blink| now + blink));
            self.light(window, !self.lit.get());
        }
        if due(&self.take_back) {
            let mut copied = self.copied.take();
            self.take_back.set((!copied.take_back(window)).then(|| now + TAKE_BACK_AGAIN));
            self.copied.set(copied);
        }
        if due(&self.gone) && !self.over.get() {
            self.to_do.borrow_mut().push_back(Does::End);
        }
    }

    /// One timer for all that waits for its time. It is left alone while that stays the same: set again and again, it would
    /// never ring.
    fn set_timer(&self, window: HWND) {
        let wakes = self.desk.borrow().wake_at();
        let gone = self.gone.get().filter(|_| !self.over.get());
        let next = [wakes, self.blinks.get(), self.take_back.get(), gone].into_iter().flatten().min();
        if self.rings.replace(next) == next && next.is_some() {
            return;
        }
        // SAFETY: the window is ours, and the timer has no function to call.
        unsafe {
            match next {
                Some(at) => {
                    let milliseconds = at.saturating_duration_since(Instant::now()).as_nanos().div_ceil(1_000_000);
                    SetTimer(window, TIMER, milliseconds.clamp(USER_TIMER_MINIMUM.into(), USER_TIMER_MAXIMUM.into()) as u32, None);
                }
                None => drop(KillTimer(window, TIMER)),
            }
        }
    }

    /// Throw away what was typed and not looked at yet, but for the key that locks and the panic key: these it gives back.
    fn drop_keys(&self, window: HWND) -> Vec<Happens> {
        self.kept.replace(Some(Vec::new()));
        for (first, last) in [(WM_KEYFIRST, WM_KEYLAST), (WM_IME_COMPOSITION, WM_IME_COMPOSITION), (WM_IME_CHAR, WM_IME_KEYUP)] {
            // SAFETY: a message is plain numbers and pointers, for which zeros are fine.
            let mut message: MSG = unsafe { zeroed() };
            // SAFETY: the window is ours, and there is room for the message.
            while unsafe { PeekMessageW(&mut message, window, first, last, PM_REMOVE) } != 0 {
                match message.message {
                    WM_QUIT => {
                        // SAFETY: a plain call. This one comes whatever is asked for, and belongs to the loop in `run`.
                        unsafe { PostQuitMessage(message.wParam as i32) };
                        return self.kept.take().unwrap_or_default();
                    }
                    // (`key` below keeps it, or doesn't)
                    // SAFETY: the message is one that Windows gave.
                    WM_KEYDOWN => unsafe {
                        self.passed.set(source::own());
                        DispatchMessageW(&message);
                        self.passed.set(None);
                    },
                    _ => {}
                }
            }
        }
        self.half.set(None);
        ime::cancel(window);
        // An accent waits for its letter: a space takes it away, and leaves none. (Two may wait.)
        let (keys, mut units) = ([0u8; 256], [0u16; 8]);
        for _ in 0..2 {
            // SAFETY: the buffers outlive the call, with their true lengths.
            unsafe { ToUnicodeEx(VK_SPACE.into(), 0x39, keys.as_ptr(), units.as_mut_ptr(), units.len() as i32, 0, GetKeyboardLayout(0)) };
        }
        self.kept.take().unwrap_or_default()
    }

    /// The size, first of all and after each change. (A window that is minimised has none.)
    fn resized(&self, window: HWND) {
        let mut inside = RECT::default();
        // SAFETY: the window is ours, and the rectangle may be written.
        let (minimised, dpi) = unsafe {
            GetClientRect(window, &mut inside);
            (IsIconic(window) != 0, GetDpiForWindow(window))
        };
        let size = (inside.right, inside.bottom, dpi);
        if !minimised && self.size.replace(size) != size {
            self.painter.borrow_mut().resize(inside.right as u32, inside.bottom as u32, dpi);
            // (whole points: what is left over at the edge is ground)
            let points = |pixels: i32| (i64::from(pixels) * 96 / i64::from(dpi.max(48))).clamp(0, MAX_SIDE.into()) as u16;
            self.happens(Happens::Sized { width: points(inside.right), height: points(inside.bottom) });
            // The pixels are new, also where the desk sees no change: at another scale.
            self.to_do.borrow_mut().push_back(Does::Paint);
            self.act(window);
        }
    }

    /// Give the window the size for what it shows: small for a page alone, large for the chats. It is left as it is while it
    /// fills the screen or is minimised, and once you have made it another size, until it shows something else.
    fn fit(&self, window: HWND) {
        let (wants, fits) = (self.wants.get(), self.fits.get());
        // SAFETY: the window is ours.
        if wants == fits || unsafe { IsZoomed(window) != 0 || IsIconic(window) != 0 } {
            return;
        }
        self.fits.set(wants);
        let (wide, high, dpi) = self.size.get();
        let points = |pixels: i32| (i64::from(pixels) * 96 / i64::from(dpi.max(48))) as i32;
        if fits.is_none() {
            self.large.set((points(wide), points(high)));
        }
        let size = match wants {
            // (from page to page only the height changes)
            Some(high) => (if fits.is_some() { points(wide) } else { FIRST.0 }, i32::from(high).max(LEAST[0].1)),
            None => self.large.get(),
        };
        place_seen(window, size, wants.is_some() != fits.is_some());
    }

    /// Something came from the other parts, or one of them is gone.
    fn hear(&self, window: HWND) {
        self.came.store(false, Ordering::SeqCst); // (before looking: what comes from now on wakes it again)
        let mut more = self.acting.get(); // (then not now: what is on the screen must stay as it is until all is done)
        if !more {
            let is_over = self.link.is_over(); // (asked first, so that all it still said is heard)
            let mut heard = 0;
            while let Some(what) = (heard < AT_ONCE).then(|| self.link.told()).flatten() {
                heard += 1;
                self.over.set(self.over.get() || matches!(what, WindowGets::Over { .. }));
                self.happens(Happens::Told(what));
                self.act(window);
            }
            more = heard == AT_ONCE;
            // Of pictures that follow each other only the last is worth drawing.
            let said = |what| {
                if let ToWindow::Show(picture) = &what {
                    self.wants.set(picture.alone);
                }
                self.happens(Happens::Said(what));
                self.act(window);
                self.fit(window);
            };
            let mut picture = None;
            heard = 0;
            while let Some(what) = (heard < AT_ONCE).then(|| self.link.next()).flatten() {
                heard += 1;
                if let ToWindow::Show(_) = what {
                    picture = Some(what);
                } else {
                    picture.take().into_iter().chain([what]).for_each(said);
                }
            }
            picture.into_iter().for_each(said);
            more |= heard == AT_ONCE;
            if is_over && !more && self.gone.get().is_none() {
                self.gone.set(Some(Instant::now() + SAY_WHY));
                if !self.over.get() {
                    said(ToWindow::Wipe); // nobody is there any more to lock it
                }
            }
        }
        if more {
            // SAFETY: the window is ours.
            unsafe { PostMessageW(window, WM_APP, 0, 0) };
        }
    }

    /// Whether the window is in front may have changed.
    fn look_front(&self, window: HWND) {
        let front = source::is_front(window);
        if self.front.replace(front) != front {
            self.happens(Happens::Front(front));
            self.show_cursor(window);
        }
    }

    /// `own`: it is a key of this computer. None: it is one that types a letter, or for Windows.
    fn key(&self, window: HWND, key: u16, long: LPARAM, own: bool) -> Option<()> {
        let again = keys::again(long);
        let press = keys::press(key, long, held());
        if let Some(kept) = self.kept.borrow_mut().as_mut() {
            if let Some(keys::Press::Key(key @ KeyEvent { code: KeyCode::Char('x' | 'l'), .. })) = press {
                kept.push(Happens::Key { key, again, own });
            }
            return Some(());
        }
        match press? {
            keys::Press::Key(key) => self.happens(Happens::Key { key, again, own }),
            keys::Press::Paste if again => {}
            keys::Press::Paste => {
                if let Some(text) = clipboard::read(window, MOST_PASTED) {
                    self.happens(Happens::Pasted(text));
                }
            }
        }
        Some(())
    }

    fn typed(&self, unit: u16) {
        let (letter, half) = keys::letter(self.half.take(), unit);
        self.half.set(half);
        if let Some(letter) = letter {
            self.happens(Happens::Typed(letter.to_string().into()));
        }
    }

    fn pointer(&self, what: Pointer, (x, y): (i16, i16), own: bool) {
        self.happens(Happens::Pointer { what, x, y, own });
    }

    /// The left button, the wheel, and where the mouse is. `at`: in pixels, from the top left of the inside.
    fn mouse(&self, window: HWND, message: u32, at: (i32, i32), own: bool) {
        // SAFETY: the window is ours.
        let dpi = unsafe { GetDpiForWindow(window) };
        let place = (keys::point(at.0, dpi), keys::point(at.1, dpi));
        match message {
            WM_LBUTTONDOWN => {
                self.watch(window);
                self.pressed.set(true);
                // SAFETY: the window is ours. From now on it hears of the mouse wherever that is, until the button is let go.
                unsafe { SetCapture(window) };
                self.pointer(Pointer::Pressed, place, own);
            }
            WM_LBUTTONUP => {
                if !self.pressed.replace(false) {
                    return; // pressed somewhere else
                }
                // SAFETY: a plain call.
                unsafe { ReleaseCapture() };
                self.pointer(Pointer::Released, place, own);
                let (width, height, _) = self.size.get();
                if (0..width).contains(&at.0) && (0..height).contains(&at.1) {
                    self.watch(window);
                } else {
                    self.left();
                }
            }
            _ => {
                self.watch(window);
                self.pointer(Pointer::Moved, place, own);
            }
        }
    }

    /// Have Windows say when the mouse leaves. (Not while the button is down: outside, it would say so at each move.)
    fn watch(&self, window: HWND) {
        if self.pressed.get() || self.watched.replace(true) {
            return;
        }
        let mut wish =
            TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: window, dwHoverTime: 0 };
        // SAFETY: the window is ours, and the record outlives the call.
        unsafe { TrackMouseEvent(&mut wish) };
    }

    fn left(&self) {
        self.watched.set(false);
        self.pointer(Pointer::Left, NOWHERE, false);
    }

    fn wheel(&self, window: HWND, by: i16, long: LPARAM, own: bool) {
        let (points, left) = keys::turned(self.wheel.get(), by);
        self.wheel.set(left);
        if points == 0 {
            return;
        }
        let (x, y) = keys::pair(long);
        let mut at = POINT { x, y };
        // SAFETY: the window is ours, and the place may be written. (Only of the wheel it is one on the screen.)
        let dpi = unsafe {
            ScreenToClient(window, &mut at);
            GetDpiForWindow(window)
        };
        self.pointer(Pointer::Wheel(points), (keys::point(at.x, dpi), keys::point(at.y, dpi)), own);
    }

    /// What Windows gets as an answer. None: this is for Windows itself to deal with.
    fn message(&self, window: HWND, message: u32, wide: WPARAM, long: LPARAM) -> Option<LRESULT> {
        match message {
            WM_PAINT => {
                paint(window, &self.painter.borrow());
                return Some(0);
            }
            WM_ERASEBKGND | WM_QUERYENDSESSION => return Some(1),
            WM_GETMINMAXINFO => {
                // SAFETY: the window is ours, though it may not be whole yet.
                let dpi = unsafe { GetDpiForWindow(window) };
                let (x, y) = with_frame(LEAST[usize::from(self.fits.get().is_none())], dpi);
                if let Some(record) = memory::record::<MINMAXINFO>(long) {
                    // SAFETY: with this message Windows hands over such a record, to be written, and there is one.
                    unsafe { (*record).ptMinTrackSize = POINT { x, y } };
                }
                return Some(0);
            }
            WM_SIZE => {
                self.resized(window);
                self.fit(window); // (what waited while it filled the screen)
            }
            WM_DPICHANGED => {
                if let Some(wanted) = memory::record::<RECT>(long) {
                    // SAFETY: with this message Windows hands over a rectangle, and there is one.
                    place(window, unsafe { *wanted });
                }
                self.resized(window); // (as large as before, it had no WM_SIZE)
            }
            WM_MOVE => self.happens(Happens::Moved),
            WM_APP => {
                self.look_front(window);
                self.hear(window);
            }
            WM_TIMER if wide == TIMER => {
                self.rings.set(None);
                self.look_front(window);
                self.time(window);
            }
            WM_ACTIVATE => {
                self.look_front(window);
                self.act(window);
                // (it may be so only once this message is done)
                // SAFETY: the window is ours.
                unsafe { PostMessageW(window, WM_APP, 0, 0) };
                return None; // Windows gives it the keyboard
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let Some(own) = self.passed.take() else { return Some(0) };
                self.look_front(window);
                self.key(window, wide as u16, long, own)?;
            }
            #[cfg(test)]
            WM_CHAR if source::tests::INPUT.get() => self.typed(wide as u16),
            // `letters_of` and `ime` take the letters.
            WM_CHAR | WM_DEADCHAR | WM_SYSCHAR | WM_SYSDEADCHAR | WM_IME_CHAR => return Some(0),
            WM_IME_COMPOSITION => {
                if long as u32 & GCS_RESULTSTR != 0 && source::is_front(window) {
                    if let Some(text) = ime::done(window).filter(|text| !text.is_empty()) {
                        self.happens(Happens::Typed(text));
                        self.act(window);
                    }
                }
                // SAFETY: passed on, for what is still being written.
                return Some(unsafe { DefWindowProcW(window, message, wide, long & !(GCS_RESULTSTR as LPARAM)) });
            }
            // Alt or F10 alone: from then on, keys would go to a menu that is not there.
            WM_SYSCOMMAND if wide & 0xfff0 == SC_KEYMENU as usize && long == 0 => {}
            WM_MOUSEMOVE | WM_LBUTTONDOWN | WM_LBUTTONUP => {
                self.look_front(window);
                self.mouse(window, message, keys::pair(long), source::own()?);
            }
            WM_MOUSELEAVE => {
                if self.watched.replace(false) && !self.pressed.get() {
                    self.left();
                }
            }
            // Something else took the mouse while the button was down. It is let go nowhere, so that this clicks nothing.
            WM_CAPTURECHANGED if long != window as LPARAM && self.pressed.replace(false) => {
                self.pointer(Pointer::Released, NOWHERE, false);
                self.left();
            }
            WM_MOUSEWHEEL => self.wheel(window, (wide >> 16) as i16, long, source::own()?),
            WM_DROPFILES => {
                let files = memory::dropped(wide as HDROP);
                if files.is_empty() {
                    return Some(0);
                }
                // SAFETY: the window is ours. The question is answered only in front.
                unsafe { SetForegroundWindow(window) };
                files.into_iter().for_each(|file| self.happens(Happens::Dropped(file)));
            }
            WM_CLOSE => self.happens(Happens::Close),
            WM_ENDSESSION if wide != 0 => self.happens(Happens::Close),
            // SAFETY: only ends the loop in `run`.
            WM_DESTROY => unsafe { PostQuitMessage(0) },
            _ => return None,
        }
        self.act(window);
        Some(0)
    }
}

/// The window, not shown yet.
fn make() -> io::Result<HWND> {
    // SAFETY: the names are NUL-terminated and static, `window` has the signature that Windows expects, and all other
    // fields may be zero.
    let window = unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window),
            hInstance: instance,
            lpszClassName: w!("ChattyWindow"),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            ..zeroed()
        };
        // (there already: from a window before this one)
        if RegisterClassW(&class) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            return Err(Error::last_os_error());
        }
        let (any, none) = (CW_USEDEFAULT, null_mut());
        CreateWindowExW(0, class.lpszClassName, w!("Chatty"), WS_OVERLAPPEDWINDOW, any, any, any, any, none, null_mut(), instance, null())
    };
    if window.is_null() {
        return Err(Error::last_os_error());
    }
    Ok(window)
}

/// How many pixels a window has with its frame, that has these points without it.
fn with_frame((width, height): (i32, i32), dpi: u32) -> (i32, i32) {
    let dpi = if dpi == 0 { 96 } else { dpi };
    let pixels = |points: i32| (points * dpi as i32 + 95) / 96;
    let mut around = RECT { left: 0, top: 0, right: pixels(width), bottom: pixels(height) };
    // SAFETY: the rectangle may be written.
    unsafe { AdjustWindowRectExForDpi(&mut around, WS_OVERLAPPEDWINDOW, 0, 0, dpi) };
    (around.right - around.left, around.bottom - around.top)
}

/// Give the window this size in points, but no more than its screen has room for, and move it to where all of it is seen.
/// Its middle stays where it is, or its corner.
fn place_seen(window: HWND, size: (i32, i32), middle: bool) {
    let (mut now, mut screen) = (RECT::default(), MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() });
    // SAFETY: the window is ours, and the records may be written, with their true size.
    let (dpi, known) = unsafe {
        GetWindowRect(window, &mut now);
        (GetDpiForWindow(window), GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &mut screen) != 0)
    };
    let (mut width, mut height) = with_frame(size, dpi);
    if middle {
        now.left += (now.right - now.left - width) / 2;
        now.top += (now.bottom - now.top - height) / 2;
    }
    if known {
        let room = screen.rcWork;
        (width, height) = (width.min(room.right - room.left), height.min(room.bottom - room.top));
        now.left = now.left.min(room.right - width).max(room.left);
        now.top = now.top.min(room.bottom - height).max(room.top);
    }
    place(window, RECT { right: now.left + width, bottom: now.top + height, ..now });
}

fn place(window: HWND, to: RECT) {
    let (width, height) = (to.right - to.left, to.bottom - to.top);
    // SAFETY: the window is ours.
    unsafe { SetWindowPos(window, null_mut(), to.left, to.top, width, height, SWP_NOZORDER | SWP_NOACTIVATE) };
}

/// A dark title bar, where Windows has it. Its DLL is loaded only now: it is not among those that are always there.
fn dark_title(window: HWND) {
    type Set = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> HRESULT;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    let yes: BOOL = 1;
    // SAFETY: the DLL is Windows' own, from its folder, and is never let go. This is the type of the function with this name.
    // It reads as many bytes as it is told, of a number that outlives the call.
    unsafe {
        let dll = LoadLibraryExW(w!("dwmapi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if dll.is_null() {
            return;
        }
        if let Some(set) = GetProcAddress(dll, s!("DwmSetWindowAttribute")) {
            let set = transmute::<unsafe extern "system" fn() -> isize, Set>(set);
            set(window, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const yes).cast(), size_of::<BOOL>() as u32);
        }
    }
}

/// The keys that were held when the message came that is looked at now.
fn held() -> KeyModifiers {
    [(VK_SHIFT, KeyModifiers::SHIFT), (VK_MENU, KeyModifiers::ALT), (VK_CONTROL, KeyModifiers::CONTROL)]
        .into_iter()
        // SAFETY: a plain call.
        .filter(|(key, _)| unsafe { GetKeyState((*key).into()) } < 0)
        .fold(KeyModifiers::NONE, |all, (_, one)| all | one)
}

/// What Windows makes of this key: the letters, and zeros after them. They come as messages, which any program can post, so at no
/// other time one is taken for a letter. (Windows gives those that were posted before it gives a key: none waits now.)
///
/// This comes before all else that is done about the key: a letter that a program typed, as the panel for emoji does, is there
/// only until then.
fn letters_of(window: HWND, key: &MSG) -> Zeroizing<[u16; MOST_LETTERS]> {
    let mut letters = Zeroizing::new([0; MOST_LETTERS]);
    let mut count = 0;
    // SAFETY: the key is a message that Windows gave. A message is plain numbers and pointers, for which zeros are fine, and there
    // is room for it. The window is ours.
    unsafe {
        TranslateMessage(key);
        let mut message: MSG = zeroed();
        for (first, last) in [(WM_CHAR, WM_DEADCHAR), (WM_SYSCHAR, WM_SYSDEADCHAR)] {
            for _ in 0..MOST_LETTERS {
                if PeekMessageW(&mut message, window, first, last, PM_REMOVE) == 0 {
                    break;
                }
                match message.message {
                    // (it comes whatever is asked for, and belongs to the loop in `run`)
                    WM_QUIT => {
                        PostQuitMessage(message.wParam as i32);
                        return letters;
                    }
                    WM_CHAR if message.wParam != 0 && count < MOST_LETTERS => {
                        letters[count] = message.wParam as u16;
                        count += 1;
                    }
                    // A letter with Alt is for a menu, and there is none: Windows would beep. Alt and Space opens the window's own.
                    WM_SYSCHAR if message.wParam == usize::from(b' ') => {
                        DefWindowProcW(window, message.message, message.wParam, message.lParam);
                    }
                    _ => {}
                }
            }
        }
    }
    letters
}

/// A message that waited and that Windows itself never posts: another program did, and Windows would believe it.
fn is_made_up(window: HWND, message: &MSG) -> bool {
    match message.message {
        // The number at its end is a function to call. The window's own timer has none; those of input methods may.
        WM_TIMER if message.hwnd == window => message.wParam != TIMER || message.lParam != 0,
        WM_TIMER => message.lParam != 0 && !memory::is_code(message.lParam),
        WM_DESTROY | WM_NCDESTROY | WM_HELP => message.hwnd == window,
        _ => false,
    }
}

/// Put the pixels on the screen where Windows wants them.
fn paint(window: HWND, painter: &Painter) {
    // SAFETY: the window is ours, called for WM_PAINT, and the record may be written.
    unsafe {
        let mut wanted: PAINTSTRUCT = zeroed();
        let screen = BeginPaint(window, &mut wanted);
        put(screen, painter);
        EndPaint(window, &wanted);
    }
}

fn put(screen: HDC, painter: &Painter) {
    // SAFETY: a record of numbers, for which zeros are fine. The pixels are as many as it says, and none is written.
    unsafe {
        let mut info: BITMAPINFO = zeroed();
        info.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: painter.width(),
            biHeight: -painter.height(), // from the top
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..zeroed()
        };
        let (width, height) = (painter.width() as u32, painter.height() as u32);
        SetDIBitsToDevice(screen, 0, 0, width, height, 0, 0, 0, height, painter.pixels().as_ptr().cast(), &info, DIB_RGB_COLORS);
    }
}

/// What Windows calls for each message. (A panic ends the program here: Rust lets none out of such a function.)
unsafe extern "system" fn window(window: HWND, message: u32, wide: WPARAM, long: LPARAM) -> LRESULT {
    let open = OPEN.with_borrow(Clone::clone);
    let answer = open.and_then(|open| open.message(window, message, wide, long));
    // SAFETY: passed on as it came.
    answer.unwrap_or_else(|| unsafe { DefWindowProcW(window, message, wide, long) })
}
