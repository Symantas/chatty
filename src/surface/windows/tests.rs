// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The real window, with links that a test holds. Where no window can be made (no desktop), these tests do nothing.

use std::collections::VecDeque;
use std::sync::atomic::AtomicIsize;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use windows_sys::Win32::Graphics::Gdi::{GetDC, GetPixel, ReleaseDC};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::Ime::GCS_RESULTSTR;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::Shell::DROPFILES;

use super::source::tests::{FRONT, INPUT};
use super::*;
use crate::files::Look;
use crate::parts::wire::WindowAsks;
use crate::surface::{colors, Area, FilesTo, Picture, Shape};

/// Long enough for the slowest computer: it is waited for only if something is wrong.
const DEADLINE: Duration = Duration::from_secs(30);

enum Next {
    To(ToWindow),
    /// Something to do on the window's own thread, in between.
    Do(Box<dyn FnOnce(HWND) + Send>),
}

#[derive(Debug, PartialEq)]
enum Heard {
    Said(FromWindow),
    Asked(WindowAsks),
    /// The window waits for messages now. (Its number, as a pointer can't go to another thread.)
    Awake,
    /// [`run`] returned, and whether it left nothing behind.
    Over {
        well: bool,
        clean: bool,
    },
}

struct Held {
    next: Mutex<VecDeque<Next>>,
    told: Mutex<VecDeque<WindowGets>>,
    over: AtomicBool,
    wake: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    window: AtomicIsize,
    heard: Sender<Heard>,
}

/// Chatty's window, among those that Windows makes besides.
unsafe extern "system" fn keep(window: HWND, to: LPARAM) -> BOOL {
    let mut name = [0; 32];
    // SAFETY: there is room for the name, and `to` is the place that `wake_with` has for the window.
    unsafe {
        let length = GetClassNameW(window, name.as_mut_ptr(), name.len() as i32);
        if String::from_utf16_lossy(&name[..length as usize]) == "ChattyWindow" {
            *(to as *mut HWND) = window;
        }
    }
    1
}

impl Link for Held {
    fn send(&self, what: FromWindow) -> io::Result<()> {
        self.heard.send(Heard::Said(what)).map_err(io::Error::other)
    }

    fn next(&self) -> Option<ToWindow> {
        loop {
            let next = self.next.lock().unwrap().pop_front()?;
            match next {
                Next::To(what) => return Some(what),
                Next::Do(what) => what(self.window.load(Ordering::SeqCst) as HWND),
            }
        }
    }

    fn ask(&self, what: WindowAsks) -> io::Result<()> {
        self.heard.send(Heard::Asked(what)).map_err(io::Error::other)
    }

    fn told(&self) -> Option<WindowGets> {
        self.told.lock().unwrap().pop_front()
    }

    fn is_over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }

    /// (on the window's own thread, which has no other window)
    fn wake_with(&self, wake: Box<dyn Fn() + Send + Sync>) {
        let mut window: HWND = null_mut();
        // SAFETY: the place may be written, and is by `keep` alone, during the call.
        unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(keep), (&raw mut window) as LPARAM) };
        self.window.store(window as isize, Ordering::SeqCst);
        *self.wake.lock().unwrap() = Some(wake);
        self.heard.send(Heard::Awake).unwrap();
    }
}

struct Opened {
    held: Arc<Held>,
    heard: Receiver<Heard>,
    thread: Option<JoinHandle<()>>,
    /// One at a time: they would take the front from each other.
    _alone: MutexGuard<'static, ()>,
}

impl Opened {
    fn new() -> Option<Opened> {
        static ALONE: Mutex<()> = Mutex::new(());
        let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let (sender, heard) = channel();
        let held = Arc::new(Held {
            next: Mutex::default(),
            told: Mutex::default(),
            over: AtomicBool::new(false),
            wake: Mutex::default(),
            window: AtomicIsize::new(0),
            heard: sender.clone(),
        });
        let link = held.clone();
        let thread = std::thread::spawn(move || {
            // What is posted here stands for a person, and the window for the one in front, until a test says otherwise.
            INPUT.set(true);
            FRONT.set(true);
            let well = run(link).inspect_err(|e| eprintln!("no window: {e}")).is_ok();
            sender.send(Heard::Over { well, clean: OPEN.with_borrow(Option::is_none) }).unwrap();
        });
        let opened = Opened { held, heard, thread: Some(thread), _alone: alone };
        loop {
            match opened.heard() {
                Heard::Awake => return Some(opened),
                Heard::Over { clean, .. } => {
                    assert!(clean);
                    eprintln!("skipped: no window can be made here");
                    return None;
                }
                _ => {}
            }
        }
    }

    fn window(&self) -> HWND {
        self.held.window.load(Ordering::SeqCst) as HWND
    }

    #[track_caller]
    fn heard(&self) -> Heard {
        self.heard.recv_timeout(DEADLINE).expect("the window says nothing")
    }

    /// What it says next, but for what comes when it pleases Windows: the real mouse may be anywhere.
    #[track_caller]
    fn said(&self) -> Heard {
        self.said_but(|what| matches!(what, Pointer::Moved | Pointer::Left))
    }

    #[track_caller]
    fn said_but(&self, skip: impl Fn(Pointer) -> bool) -> Heard {
        loop {
            match self.heard() {
                Heard::Said(FromWindow::Front(_) | FromWindow::Size { .. }) | Heard::Asked(WindowAsks::Used) => {}
                Heard::Said(FromWindow::Pointer { what, .. }) if skip(what) => {}
                other => return other,
            }
        }
    }

    /// Only what is on the screen gets keys and clicks.
    fn show_something(&self) {
        self.give([picture(1, Vec::new())]);
        assert_eq!(self.said(), Heard::Said(FromWindow::Shown(1)));
    }

    /// As another program would say it. It waits its turn.
    fn post(&self, message: u32, wide: WPARAM, long: LPARAM) {
        // SAFETY: plain numbers. If the window is gone, nothing happens.
        unsafe { PostMessageW(self.window(), message, wide, long) };
    }

    fn give(&self, next: impl IntoIterator<Item = Next>) {
        self.held.next.lock().unwrap().extend(next);
        self.wake();
    }

    fn wake(&self) {
        self.held.wake.lock().unwrap().as_ref().unwrap()();
    }

    /// Do this on the window's thread, and wait for what it gives.
    fn there<T: Send + 'static>(&self, what: impl FnOnce(HWND) -> T + Send + 'static) -> T {
        let (done, wait) = channel();
        self.give([Next::Do(Box::new(move |window| done.send(what(window)).unwrap()))]);
        wait.recv_timeout(DEADLINE).expect("the window's thread is busy")
    }

    /// Hold these keys down for the window's thread, and no others.
    fn hold(&self, held: &'static [u16]) {
        self.there(move |_| {
            let mut keys = [0u8; 256];
            held.iter().for_each(|key| keys[usize::from(*key)] = 0x80);
            // SAFETY: as many keys as there have to be, which outlive the call.
            assert_ne!(unsafe { SetKeyboardState(keys.as_ptr()) }, 0);
        });
    }

    #[track_caller]
    fn close(mut self) -> Vec<Heard> {
        self.post(WM_CLOSE, 0, 0);
        self.ended()
    }

    #[track_caller]
    fn ended(&mut self) -> Vec<Heard> {
        let mut all = Vec::new();
        loop {
            match self.heard() {
                Heard::Over { well, clean } => {
                    assert!(well && clean);
                    self.thread.take().unwrap().join().unwrap();
                    return all;
                }
                other => all.push(other),
            }
        }
    }
}

fn at(x: i16, y: i16) -> LPARAM {
    (i32::from(y) << 16 | i32::from(x as u16)) as LPARAM
}

fn picture(number: u32, shapes: Vec<Shape>) -> Next {
    Next::To(ToWindow::Show(Picture { number, width: 960, height: 640, shapes, files: None, alone: None }))
}

fn inside(window: HWND) -> (i32, i32) {
    let mut inside = RECT::default();
    // SAFETY: the rectangle may be written.
    unsafe { GetClientRect(window, &mut inside) };
    (inside.right, inside.bottom)
}

/// The pixel that is on the screen there.
fn pixel(window: HWND, x: i32, y: i32) -> crate::look::Rgb {
    // SAFETY: the window's own picture is asked for, and given back.
    let color = unsafe {
        let screen = GetDC(window);
        let color = GetPixel(screen, x, y);
        ReleaseDC(window, screen);
        color
    };
    (color as u8, (color >> 8) as u8, (color >> 16) as u8)
}

/// A drop of these files, as the Explorer makes it.
fn drop_of(files: &[&str]) -> HDROP {
    let names: Vec<u16> = files.iter().flat_map(|name| name.encode_utf16().chain([0])).chain([0]).collect();
    let head = size_of::<DROPFILES>();
    // SAFETY: the memory is as large as what is written into it, and starts with zeros.
    unsafe {
        let drop = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, head + names.len() * 2);
        let start = GlobalLock(drop).cast::<u8>();
        start.cast::<DROPFILES>().write_unaligned(DROPFILES { pFiles: head as u32, fWide: 1, ..zeroed() });
        start.add(head).copy_from_nonoverlapping(names.as_ptr().cast(), names.len() * 2);
        GlobalUnlock(drop);
        drop
    }
}

fn typed(text: &str) -> Heard {
    Heard::Said(FromWindow::Typed(text.to_owned().into()))
}

fn key(code: KeyCode, held: KeyModifiers) -> Heard {
    Heard::Said(FromWindow::Key(KeyEvent::new(code, held)))
}

fn pointer(what: Pointer, x: i16, y: i16) -> Heard {
    Heard::Said(FromWindow::Pointer { what, x, y })
}

/// It is as high as a page alone says, and large with the chats. The size that you give it then is kept over a lock.
#[test]
fn it_is_as_large_as_what_it_shows() {
    let Some(opened) = Opened::new() else { return };
    let shows = |number, alone| {
        let picture = Picture { number, width: 412, height: 420, alone, ..Picture::default() };
        opened.give([Next::To(ToWindow::Show(picture))]);
        while opened.heard() != Heard::Said(FromWindow::Shown(number)) {}
        opened.there(|window| {
            // SAFETY: the window is there.
            let dpi = unsafe { GetDpiForWindow(window) } as i32;
            let (width, height) = inside(window);
            (width * 96 / dpi, height * 96 / dpi)
        })
    };
    // (the screen of a test may have no room for the large one)
    let near = |(w, h): (i32, i32), (x, y): (i32, i32)| (x - 2..=x + 2).contains(&w) && (y - 2..=y + 2).contains(&h);
    assert!(near(shows(1, Some(500)), (FIRST.0, 500)));
    assert!(near(shows(2, Some(300)), (FIRST.0, 300)));
    let large = shows(3, None);
    assert!(large.0 > FIRST.0 && large.0 <= LARGE.0 + 2 && large.1 > 300 && large.1 <= LARGE.1 + 2, "{large:?}");
    opened.there(|window| place_seen(window, (600, 440), false));
    assert!(near(shows(4, None), (600, 440)));
    assert!(near(shows(5, Some(300)), (FIRST.0, 300)));
    assert!(near(shows(6, None), (600, 440)));
    opened.close();
}

#[test]
fn it_opens_shows_its_ground_and_closes() {
    let Some(opened) = Opened::new() else { return };
    let (dpi, (width, height), color) = opened.there(|window| {
        // SAFETY: the window is there.
        (unsafe { GetDpiForWindow(window) } as i32, inside(window), pixel(window, 9, 9))
    });
    // (smaller only where the screen is)
    assert!(width <= FIRST.0 * dpi / 96 + 1 && height <= FIRST.1 * dpi / 96 + 1, "{width} x {height}");
    assert!(width >= LEAST[0].0 * dpi / 96 && height >= LEAST[0].1 * dpi / 96, "{width} x {height}");
    assert_eq!(color, colors::GROUND);
    let closed = opened.close().into_iter().filter(|heard| *heard == Heard::Said(FromWindow::Closed)).count();
    assert_eq!(closed, 1);
}

#[test]
fn it_stays_large_enough_and_follows_what_windows_suggests() {
    let Some(opened) = Opened::new() else { return };
    let smallest = || {
        opened.there(|window| {
            place(window, RECT { left: 10, top: 10, right: 60, bottom: 60 });
            // SAFETY: the window is there.
            (unsafe { GetDpiForWindow(window) } as i32, inside(window))
        })
    };
    let least = |dpi: i32, (width, height): (i32, i32)| ((width * dpi + 95) / 96, (height * dpi + 95) / 96);
    let (dpi, alone) = smallest();
    assert_eq!(alone, least(dpi, LEAST[0]));
    opened.show_something();
    assert_eq!(smallest(), (dpi, least(dpi, LEAST[1])), "with the chats");
    let (wanted, is, color) = opened.there(|window| {
        let (wanted, mut is) = (RECT { left: 20, top: 30, right: 820, bottom: 730 }, RECT::default());
        // SAFETY: the window is there, and both rectangles outlive the calls.
        unsafe {
            SendMessageW(window, WM_DPICHANGED, 96 << 16 | 96, (&raw const wanted) as LPARAM);
            GetWindowRect(window, &mut is);
        }
        let (width, height) = inside(window);
        (wanted, is, pixel(window, width - 1, height - 1))
    });
    if dpi == 96 {
        assert_eq!((is.left, is.top, is.right, is.bottom), (wanted.left, wanted.top, wanted.right, wanted.bottom));
    }
    assert_eq!(color, colors::GROUND, "drawn up to its last corner");
    opened.close();
}

#[test]
fn the_end_of_the_session_closes_it() {
    let Some(mut opened) = Opened::new() else { return };
    // Asked, and then it was called off.
    // SAFETY: plain numbers.
    assert_eq!(unsafe { SendMessageW(opened.window(), WM_QUERYENDSESSION, 0, 0) }, 1);
    opened.post(WM_ENDSESSION, 0, 0);
    opened.there(|_| {});
    opened.post(WM_ENDSESSION, 1, 0);
    assert!(opened.ended().contains(&Heard::Said(FromWindow::Closed)));
}

/// Say at once which message comes next, past what the tests keep back: so a crash names it.
fn next_is(message: u32) {
    use std::io::Write;
    let _ = write!(std::io::stderr(), "{message:x} ");
}

const ODD: [usize; 8] = [0, 1, 0xd83d, VK_TAB as usize, 0xffff, 0x7ffe_0000, 0x7fff_7fff, 0x8000_8000];

#[test]
fn odd_messages_in_any_order_do_no_harm() {
    for person in [true, false] {
        let Some(opened) = Opened::new() else { return };
        opened.show_something();
        opened.there(move |_| INPUT.set(person));
        for message in [
            WM_KEYDOWN,
            WM_CHAR,
            WM_SYSKEYUP,
            WM_SYSCHAR,
            WM_KEYUP,
            WM_IME_COMPOSITION,
            WM_IME_CHAR,
            WM_CAPTURECHANGED,
            WM_MOUSELEAVE,
            WM_LBUTTONUP,
            WM_LBUTTONDOWN,
            WM_LBUTTONDOWN,
            WM_MOUSEMOVE,
            WM_MOUSEWHEEL,
            WM_TIMER,
            WM_APP,
            WM_DROPFILES,
            WM_ERASEBKGND,
            WM_PAINT,
            WM_SIZE,
            WM_ACTIVATE,
            WM_GETMINMAXINFO,
            WM_DPICHANGED,
            WM_DESTROY,
            WM_NCDESTROY,
            WM_HELP,
        ] {
            next_is(message);
            for wide in ODD {
                for long in ODD {
                    opened.post(message, wide, long as LPARAM);
                }
            }
            opened.there(|_| {});
        }
        opened.close();
    }
}

/// To the thread, and not to a window: these are looked at, too.
#[test]
fn a_timer_with_a_made_up_function_calls_nothing() {
    let Some(opened) = Opened::new() else { return };
    // SAFETY: a plain call.
    let thread = opened.there(|_| unsafe { GetCurrentThreadId() });
    next_is(WM_TIMER);
    for long in ODD {
        // SAFETY: plain numbers.
        unsafe { PostThreadMessageW(thread, WM_TIMER, 7, long as LPARAM) };
    }
    opened.there(|_| {});
    opened.close();
}

/// Bob's chat is there, a file was picked for him, and the question can be answered.
fn asked() -> Option<Opened> {
    let opened = Opened::new()?;
    let bob = FilesTo { chat: 7, name: "Bob".to_owned().into(), strip: Area { x: 0, y: 500, width: 960, height: 60 } };
    opened.give([Next::To(ToWindow::Show(Picture {
        number: 1,
        width: 960,
        height: 640,
        shapes: Vec::new(),
        files: Some(bob),
        alone: None,
    }))]);
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(1)));
    opened.post(WM_KEYDOWN, VK_RETURN.into(), 1);
    assert_eq!(opened.said(), key(KeyCode::Enter, KeyModifiers::NONE));
    opened.give([Next::To(ToWindow::PickFile)]);
    assert_eq!(opened.said(), Heard::Asked(WindowAsks::Pick));
    let file = WindowGets::File { id: 1, name: "key.txt".into(), size: 3, look: Look::NoPhoto, agreed: false };
    opened.held.told.lock().unwrap().push_back(file);
    opened.wake();
    let started = Instant::now();
    while !opened.there(|_| with_desk(Desk::is_waiting_for_yes)) {
        assert!(started.elapsed() < DEADLINE);
        std::thread::yield_now();
    }
    Some(opened)
}

fn with_desk<T>(what: impl FnOnce(&Desk) -> T) -> T {
    OPEN.with_borrow(|open| what(&open.as_ref().unwrap().desk.borrow()))
}

/// All that says a person did something: a click, a key, a letter, the wheel, the front.
fn made_up(opened: &Opened) {
    for (message, wide, long) in [
        (WM_ACTIVATE, WA_CLICKACTIVE as usize, 0),
        (WM_LBUTTONDOWN, 1, at(300, 200)),
        (WM_LBUTTONUP, 0, at(300, 200)),
        (WM_MOUSEWHEEL, 120 << 16, at(300, 200)),
        (WM_CHAR, 'a' as usize, 1),
        (WM_IME_CHAR, 'a' as usize, 1),
        (WM_IME_COMPOSITION, 'a' as usize, GCS_RESULTSTR as LPARAM),
        (WM_KEYDOWN, VK_A.into(), 0x1e_0001),
        (WM_KEYUP, VK_A.into(), 0x1e_0001),
        (WM_KEYDOWN, VK_V.into(), 1),
        (WM_KEYDOWN, VK_RETURN.into(), 1),
        (WM_KEYUP, VK_RETURN.into(), 1),
    ] {
        opened.post(message, wide, long);
        // SAFETY: plain numbers.
        unsafe { SendMessageW(opened.window(), message, wide, long) };
    }
    opened.there(|_| {});
}

/// What was heard until now that only a person can cause.
fn done_by_a_person(opened: &Opened) -> Vec<Heard> {
    let of_nobody = |heard: &Heard| {
        let moved = |what: &Pointer| matches!(what, Pointer::Moved | Pointer::Left);
        match heard {
            Heard::Said(FromWindow::Size { .. } | FromWindow::Shown(_) | FromWindow::Wiped) => true,
            Heard::Said(FromWindow::Pointer { what, .. }) => moved(what),
            _ => false,
        }
    };
    opened.heard.try_iter().filter(|heard| !of_nobody(heard)).collect()
}

#[test]
fn what_another_program_posts_is_no_click_and_no_key() {
    let Some(opened) = Opened::new() else { return };
    opened.show_something();
    done_by_a_person(&opened);
    opened.there(|_| INPUT.set(false));
    made_up(&opened);
    assert_eq!(done_by_a_person(&opened), []);
    // Keys that wait when it is wiped: none of these is the panic key.
    opened.hold(&[VK_CONTROL]);
    opened.give([
        Next::Do(Box::new(|window| {
            // SAFETY: plain numbers.
            unsafe { PostMessageW(window, WM_KEYDOWN, VK_X.into(), 1) };
        })),
        Next::To(ToWindow::Wipe),
    ]);
    opened.there(|_| {});
    opened.hold(&[]);
    assert_eq!(done_by_a_person(&opened), []);
    opened.close();
}

#[test]
fn what_another_program_posts_sends_no_file() {
    let Some(opened) = asked() else { return };
    done_by_a_person(&opened);
    opened.there(|_| INPUT.set(false));
    made_up(&opened);
    // On the button itself.
    let dpi = opened.there(|window| {
        // SAFETY: the window is there.
        unsafe { GetDpiForWindow(window) as i32 }
    });
    for x in (0..960).step_by(20) {
        let place = at((x * dpi / 96) as i16, (530 * dpi / 96) as i16);
        opened.post(WM_LBUTTONDOWN, 1, place);
        opened.post(WM_LBUTTONUP, 0, place);
    }
    assert!(opened.there(|_| with_desk(Desk::is_waiting_for_yes)));
    assert_eq!(done_by_a_person(&opened), []);
    // And the person can still say it.
    opened.there(|_| INPUT.set(true));
    opened.post(WM_KEYDOWN, VK_RETURN.into(), 1);
    assert_eq!(opened.said(), Heard::Asked(WindowAsks::Send { id: 1, chat: 7 }));
    opened.close();
}

#[test]
fn a_message_does_not_bring_the_window_to_the_front() {
    let Some(opened) = Opened::new() else { return };
    let front = |opened: &Opened| opened.there(|_| OPEN.with_borrow(|open| open.as_ref().unwrap().front.get()));
    assert!(front(&opened));
    for is in [false, true] {
        opened.there(move |_| FRONT.set(is));
        opened.post(WM_ACTIVATE, usize::from(!is), 0);
        opened.there(|_| {});
        // (without the test's own word it is as Windows says, and that may be either)
        assert_eq!(front(&opened), is || opened.there(source::is_front));
    }
    opened.close();
}

/// It clicks and types for real, so it runs only where nobody works meanwhile.
#[test]
fn a_program_that_moves_the_mouse_and_types_can_do_all_but_send_a_file() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() && std::env::var_os("CHATTY_TEST_INPUT").is_none() {
        return;
    }
    let Some(opened) = asked() else { return };
    let ready = opened.there(|window| {
        INPUT.set(false);
        FRONT.set(false);
        // SAFETY: the window is ours.
        unsafe { SetForegroundWindow(window) };
        source::is_front(window)
    });
    if !ready {
        eprintln!("skipped: another window is in front");
        return drop(opened.close());
    }
    done_by_a_person(&opened);
    let press = |key: u16, unit: u16| {
        let input = |flags| INPUT_0 { ki: KEYBDINPUT { wVk: key, wScan: unit, dwFlags: flags, time: 0, dwExtraInfo: 0 } };
        let unicode = if key == 0 { KEYEVENTF_UNICODE } else { 0 };
        let both = [unicode, unicode | KEYEVENTF_KEYUP]
            .map(|flags| windows_sys::Win32::UI::Input::KeyboardAndMouse::INPUT { r#type: INPUT_KEYBOARD, Anonymous: input(flags) });
        // SAFETY: two records, with their true size.
        assert_eq!(unsafe { SendInput(2, both.as_ptr(), size_of_val(&both[0]) as i32) }, 2);
    };
    let started = Instant::now();
    while !opened.there(|_| with_desk(Desk::has_refused_a_program)) {
        assert!(started.elapsed() < DEADLINE, "Enter never came");
        press(VK_RETURN, 0);
    }
    assert_eq!(done_by_a_person(&opened), [], "no file goes");
    press(VK_ESCAPE, 0);
    assert_eq!(opened.said(), Heard::Asked(WindowAsks::Leave { id: 1 }));
    press(VK_A, 0x1e); // a key of the keyboard, and then letters that none has
    let letter = opened.said();
    assert!(matches!(letter, Heard::Said(FromWindow::Typed(_))), "{letter:?}");
    for unit in "ž😀".encode_utf16() {
        press(0, unit);
    }
    assert_eq!(opened.said(), typed("ž"));
    assert_eq!(opened.said(), typed("😀"));
    opened.close();
}

#[test]
fn letters_and_keys_come_as_they_were_typed() {
    let Some(opened) = Opened::new() else { return };
    opened.show_something();
    opened.hold(&[]);
    opened.post(WM_KEYDOWN, VK_A.into(), 0x1e_0001); // the window's own loop makes the letter of it
    let letter = opened.said();
    assert!(matches!(letter, Heard::Said(FromWindow::Typed(_))), "{letter:?}");
    for unit in "ž😀".encode_utf16().chain([8, 0x18]) {
        opened.post(WM_CHAR, unit.into(), 1);
    }
    opened.post(WM_KEYDOWN, VK_RETURN.into(), 1);
    opened.post(WM_KEYUP, VK_RETURN.into(), 1);
    opened.post(WM_SYSKEYDOWN, VK_F10.into(), 1);
    opened.post(WM_SYSKEYUP, VK_F10.into(), 1);
    assert_eq!(opened.said(), typed("ž"));
    assert_eq!(opened.said(), typed("😀"));
    assert_eq!(opened.said(), key(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(opened.said(), key(KeyCode::F(10), KeyModifiers::NONE));
    // Now Alt was let go alone. The next letter still is one.
    // (once the window is done with that key: it throws away all letters that wait before it makes the key's own)
    opened.there(|_| {});
    opened.post(WM_SYSCOMMAND, SC_KEYMENU as usize, 0);
    opened.post(WM_CHAR, 'a' as usize, 1);
    assert_eq!(opened.said(), typed("a"));
    opened.hold(&[VK_CONTROL]);
    opened.post(WM_KEYDOWN, VK_X.into(), 1);
    assert_eq!(opened.said(), key(KeyCode::Char('x'), KeyModifiers::CONTROL));
    opened.hold(&[]);
    opened.close();
}

#[test]
fn the_mouse_is_followed_outside_while_its_button_is_down() {
    let Some(opened) = Opened::new() else { return };
    opened.show_something();
    // SAFETY: the window is there.
    let dpi = opened.there(|window| unsafe { GetDpiForWindow(window) }) as i16;
    let said = |x: i16, y: i16| (keys::point(x.into(), dpi as u32), keys::point(y.into(), dpi as u32));
    let ((x, y), (far, up)) = (said(20, 30), said(3000, -40));
    opened.post(WM_LBUTTONUP, 0, at(1, 1)); // pressed somewhere else
    opened.post(WM_LBUTTONDOWN, 1, at(20, 30));
    opened.post(WM_MOUSEMOVE, 1, at(3000, -40));
    opened.post(WM_LBUTTONUP, 0, at(3000, -40));
    assert_eq!(opened.said(), pointer(Pointer::Pressed, x, y));
    // (the real mouse may move meanwhile)
    let mut next = opened.heard();
    while next != pointer(Pointer::Moved, far, up) {
        assert!(matches!(next, Heard::Said(FromWindow::Pointer { what: Pointer::Moved, .. })), "{next:?}");
        next = opened.heard();
    }
    assert_eq!(opened.said(), pointer(Pointer::Released, far, up));
    assert_eq!(opened.said_but(|what| what == Pointer::Moved), pointer(Pointer::Left, NOWHERE.0, NOWHERE.1));
    // Another window takes the mouse.
    opened.post(WM_LBUTTONDOWN, 1, at(20, 30));
    // SAFETY: a plain call.
    opened.there(|_| unsafe { ReleaseCapture() });
    assert_eq!(opened.said(), pointer(Pointer::Pressed, x, y));
    assert_eq!(opened.said(), pointer(Pointer::Released, NOWHERE.0, NOWHERE.1));
    assert_eq!(opened.said_but(|what| what == Pointer::Moved), pointer(Pointer::Left, NOWHERE.0, NOWHERE.1));
    // The wheel: places on the screen, and small steps.
    let (left, top) = opened.there(|window| {
        let mut corner = POINT { x: 0, y: 0 };
        // SAFETY: the place may be written.
        unsafe { windows_sys::Win32::Graphics::Gdi::ClientToScreen(window, &mut corner) };
        (corner.x as i16, corner.y as i16)
    });
    for _ in 0..4 {
        opened.post(WM_MOUSEWHEEL, (-30i32 as u32 as usize & 0xffff) << 16, at(left + 20, top + 30));
    }
    for _ in 0..4 {
        assert_eq!(opened.said(), pointer(Pointer::Wheel(-15), x, y));
    }
    opened.close();
}

#[test]
fn only_the_last_of_many_pictures_is_drawn() {
    let Some(opened) = Opened::new() else { return };
    let box_of = |color| vec![Shape::Fill { area: Area { x: 0, y: 0, width: 50, height: 50 }, radius: [0; 4], color }];
    let mut next: Vec<Next> = (1..=9).map(|number| picture(number, box_of((number as u8, 0, 0)))).collect();
    next.extend([Next::To(ToWindow::Alive), picture(10, box_of((1, 2, 3))), picture(11, box_of(colors::DANGER))]);
    opened.give(next);
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(9)));
    assert_eq!(opened.said(), Heard::Said(FromWindow::Alive));
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(11)));
    assert_eq!(opened.there(|window| pixel(window, 5, 5)), colors::DANGER);
    // More than it takes at once: none is lost.
    opened.give((0..200).map(|_| Next::To(ToWindow::Alive)));
    (0..200).for_each(|_| assert_eq!(opened.said(), Heard::Said(FromWindow::Alive)));
    opened.close();
}

#[test]
fn a_wipe_takes_the_waiting_keys_but_not_the_panic_key() {
    let Some(opened) = Opened::new() else { return };
    opened.give([
        picture(1, vec![Shape::Fill { area: Area { x: 0, y: 0, width: 50, height: 50 }, radius: [0; 4], color: (200, 0, 0) }]),
        Next::Do(Box::new(|window| {
            let mut keys = [0u8; 256];
            keys[usize::from(VK_CONTROL)] = 0x80;
            // SAFETY: plain numbers for the window, and as many keys as there have to be.
            unsafe {
                SetKeyboardState(keys.as_ptr());
                PostMessageW(window, WM_CHAR, 0xd83d, 1);
                for letter in "secret".bytes() {
                    PostMessageW(window, WM_CHAR, letter.into(), 1);
                }
                PostMessageW(window, WM_KEYDOWN, VK_RETURN.into(), 1);
                PostMessageW(window, WM_KEYDOWN, VK_X.into(), 1);
                PostMessageW(window, WM_KEYDOWN, VK_X.into(), 1 << 30 | 1);
                PostMessageW(window, WM_KEYDOWN, VK_C.into(), 1);
            }
        })),
        Next::To(ToWindow::Wipe),
    ]);
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(1)));
    assert_eq!(opened.said(), Heard::Said(FromWindow::Wiped));
    assert_eq!(opened.said(), key(KeyCode::Char('x'), KeyModifiers::CONTROL));
    assert_eq!(opened.said(), key(KeyCode::Char('x'), KeyModifiers::CONTROL), "it is held");
    assert_eq!(opened.there(|window| pixel(window, 5, 5)), colors::GROUND);
    opened.post(WM_CHAR, 'a' as usize, 1); // there is nothing to type into
    let waits = |window| {
        // SAFETY: a message is plain numbers and pointers, for which zeros are fine, and there is room for it.
        unsafe { PeekMessageW(&mut zeroed(), window, WM_CHAR, WM_CHAR, PM_NOREMOVE) != 0 }
    };
    while opened.there(waits) {}
    opened.show_something();
    opened.post(WM_CHAR, 'b' as usize, 1);
    assert_eq!(opened.said(), typed("b"));
    opened.hold(&[]);
    opened.close();
}

#[test]
fn dropped_files_come_with_their_whole_names() {
    let Some(opened) = Opened::new() else { return };
    let long = format!("C:\\{}\\ž 😀.txt", "a".repeat(300));
    let who = FilesTo { chat: 1, name: "bob".to_owned().into(), strip: Area::default() };
    let shown = Picture { number: 1, width: 960, height: 640, shapes: Vec::new(), files: Some(who), alone: None };
    opened.give([Next::To(ToWindow::Show(shown))]);
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(1)));
    opened.post(WM_DROPFILES, drop_of(&[&long]) as WPARAM, 0);
    assert_eq!(opened.said(), Heard::Asked(WindowAsks::Dropped { path: long.into(), to: "bob".into() }));
    opened.close();
}

#[test]
fn when_another_part_is_gone_the_window_goes_unless_it_is_told_why() {
    let red = || picture(1, vec![Shape::Fill { area: Area { x: 0, y: 0, width: 50, height: 50 }, radius: [0; 4], color: (200, 0, 0) }]);
    let Some(mut opened) = Opened::new() else { return };
    opened.give([red()]);
    assert_eq!(opened.said(), Heard::Said(FromWindow::Shown(1)));
    opened.held.over.store(true, Ordering::SeqCst);
    opened.wake();
    assert_eq!(opened.said(), Heard::Said(FromWindow::Wiped), "at once");
    assert_eq!(opened.there(|window| pixel(window, 5, 5)), colors::GROUND);
    opened.ended();
    drop(opened);

    let Some(opened) = Opened::new() else { return };
    opened.held.told.lock().unwrap().push_back(WindowGets::Over { why: "Erased.".into() });
    opened.held.over.store(true, Ordering::SeqCst);
    opened.wake();
    // (it may do what it is given here before it looks whether a part is gone)
    let heard = |_| OPEN.with_borrow(|open| open.as_ref().is_some_and(|open| open.over.get() && open.gone.get().is_some()));
    let asked = Instant::now();
    while !opened.there(heard) {
        assert!(asked.elapsed() < DEADLINE, "it did not hear of it");
    }
    opened.there(|_| {
        OPEN.with_borrow(|open| {
            let open = open.as_ref().unwrap();
            open.gone.set(Some(Instant::now())); // its time is up
        });
    });
    opened.post(WM_TIMER, TIMER, 0);
    opened.there(|_| {}); // still there
    opened.close();
}
