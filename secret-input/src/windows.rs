// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! Standard input on Windows: its console hands over keys, not bytes.
#![allow(unsafe_code)]

use std::io::{self, IsTerminal, Read};
use std::os::windows::io::AsHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_OPERATION_ABORTED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
use zeroize::Zeroize;

use crate::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

fn handle(which: STD_HANDLE) -> HANDLE {
    // SAFETY: a plain call.
    unsafe { GetStdHandle(which) }
}

/// Standard input without a buffer: UTF-8, also from a console.
pub enum Input {
    File(std::fs::File),
    Console(Units),
}

/// What is left of a character of the console's, and whether a line starts here.
pub struct Units {
    bytes: [u8; 4],
    from: usize,
    to: usize,
    first: bool,
}

impl Input {
    pub fn new() -> io::Result<Input> {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Ok(Input::Console(Units { bytes: [0; 4], from: 0, to: 0, first: true }));
        }
        Ok(Input::File(stdin.as_handle().try_clone_to_owned()?.into()))
    }
}

impl Read for Input {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Input::File(file) => match file.read(bytes) {
                Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
                read => read,
            },
            Input::Console(units) => units.read(bytes),
        }
    }
}

impl Units {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let Some(byte) = bytes.first_mut() else { return Ok(0) };
        if self.from == self.to {
            let mut unit = unit()?;
            let mut c = match char::from_u32(unit.into()) {
                Some(c) => c,
                None => char::decode_utf16([unit, self::unit()?]).next().and_then(Result::ok).unwrap_or(char::REPLACEMENT_CHARACTER),
            };
            unit.zeroize();
            if std::mem::take(&mut self.first) && c == '\x1a' {
                return Ok(0); // Ctrl-Z: the end, as Windows' own programs take it
            }
            (self.from, self.to) = (0, c.encode_utf8(&mut self.bytes).len());
            c.zeroize();
        }
        *byte = std::mem::take(&mut self.bytes[self.from]);
        self.from += 1;
        Ok(1)
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The next unit of a line that was typed. (The console keeps the rest of it until it is asked.)
fn unit() -> io::Result<u16> {
    loop {
        let (mut unit, mut read) = (0u16, 0u32);
        // SAFETY: room for the one unit asked for, and for their number; both outlive the call.
        let done = unsafe { ReadConsoleW(handle(STD_INPUT_HANDLE), (&raw mut unit).cast(), 1, &mut read, std::ptr::null()) };
        let error = io::Error::last_os_error();
        match (done, read) {
            (0, _) => return Err(error),
            (_, 1) => return Ok(unit),
            // Ctrl-C while it waited: whoever handles that goes first.
            _ if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {}
            _ => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

#[derive(Default)]
pub struct Terminal {
    next: Option<Event>,
    records: Records,
}

impl Terminal {
    pub fn new() -> Terminal {
        Terminal::default()
    }

    pub fn take(&mut self) -> Option<Event> {
        self.next.take()
    }

    pub fn poll(&mut self, within: Duration) -> io::Result<bool> {
        let start = Instant::now();
        while self.next.is_none() {
            let left = within.saturating_sub(start.elapsed());
            // (rounded up, or the last part of a millisecond would be spent asking again and again)
            let milliseconds = left.as_nanos().div_ceil(1_000_000).try_into().unwrap_or(u32::MAX - 1);
            // SAFETY: a plain call on this process's own input.
            match unsafe { WaitForSingleObject(handle(STD_INPUT_HANDLE), milliseconds) } {
                WAIT_OBJECT_0 => self.read()?,
                WAIT_FAILED => return Err(io::Error::last_os_error()),
                _ if left.is_zero() || start.elapsed() >= within => return Ok(false),
                _ => {}
            }
        }
        Ok(true)
    }

    /// One record, which is there already.
    fn read(&mut self) -> io::Result<()> {
        let mut waiting = 0;
        // SAFETY: room for their number, which outlives the call.
        if unsafe { GetNumberOfConsoleInputEvents(handle(STD_INPUT_HANDLE), &mut waiting) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if waiting == 0 {
            // Taken by another program of this console: reading would wait for the next, however long.
            std::thread::sleep(Duration::from_millis(1));
            return Ok(());
        }
        // SAFETY: a record of numbers only, for which zeros are fine.
        let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
        let mut read = 0;
        // SAFETY: room for the one record asked for, and for their number; both outlive the call.
        if unsafe { ReadConsoleInputW(handle(STD_INPUT_HANDLE), &mut record, 1, &mut read) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 1 {
            // SAFETY: `EventType` says which of them the console wrote.
            self.next = unsafe {
                match u32::from(record.EventType) {
                    KEY_EVENT => self.records.key(&record.Event.KeyEvent),
                    MOUSE_EVENT => self.records.mouse(&record.Event.MouseEvent, screen().map_or(0, |screen| screen.srWindow.Top)),
                    FOCUS_EVENT if record.Event.FocusEvent.bSetFocus != 0 => Some(Event::FocusGained),
                    FOCUS_EVENT => Some(Event::FocusLost),
                    WINDOW_BUFFER_SIZE_EVENT => screen().map(|screen| {
                        let window = screen.srWindow;
                        let size = |from: i16, to: i16| (i32::from(to) - i32::from(from) + 1).clamp(0, u16::MAX.into()) as u16;
                        Event::Resize(size(window.Left, window.Right), size(window.Top, window.Bottom))
                    }),
                    _ => None,
                }
            };
        }
        // SAFETY: the record is this function's own, and is not used after this.
        unsafe { std::ptr::write_volatile(&mut record, std::mem::zeroed()) };
        Ok(())
    }
}

fn screen() -> Option<CONSOLE_SCREEN_BUFFER_INFO> {
    // SAFETY: a record of numbers only, for which zeros are fine.
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `info` outlives the call.
    (unsafe { GetConsoleScreenBufferInfo(handle(STD_OUTPUT_HANDLE), &mut info) } != 0).then_some(info)
}

/// What has to be known of the records before, to understand the next.
#[derive(Default)]
struct Records {
    /// The first half of a character that comes in two.
    half: Option<u16>,
    /// The mouse buttons that are down.
    buttons: u32,
}

/// The mouse's buttons, and their bits (FROM_LEFT_1ST_BUTTON_PRESSED and so on).
const BUTTONS: [(u32, MouseButton); 3] = [(1, MouseButton::Left), (2, MouseButton::Right), (4, MouseButton::Middle)];

fn modifiers(state: u32) -> KeyModifiers {
    let mut held = KeyModifiers::NONE;
    for (bits, modifier) in [
        (SHIFT_PRESSED, KeyModifiers::SHIFT),
        (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED, KeyModifiers::ALT),
        (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED, KeyModifiers::CONTROL),
    ] {
        if state & bits != 0 {
            held |= modifier;
        }
    }
    held
}

impl Records {
    fn key(&mut self, record: &KEY_EVENT_RECORD) -> Option<Event> {
        let held = modifiers(record.dwControlKeyState);
        let down = record.bKeyDown != 0;
        // SAFETY: both fields of the union are the same two bytes.
        let unit = unsafe { record.uChar.UnicodeChar };
        let virtual_key = record.wVirtualKeyCode;
        let event = |code| {
            let kind = if down { KeyEventKind::Press } else { KeyEventKind::Release };
            Some(Event::Key(KeyEvent { kind, ..KeyEvent::new(code, held) }))
        };
        // What Alt and a number type comes as Alt is let go. The keys of that number say nothing.
        let by_number = virtual_key == VK_MENU && !down && unit != 0;
        if held == KeyModifiers::ALT && (VK_NUMPAD0..=VK_NUMPAD9).contains(&virtual_key) {
            return None;
        }
        let code = match virtual_key {
            _ if (0xd800..0xe000).contains(&unit) => {
                // Half a character. Each half is a key of its own, pressed and let go.
                if !down && !by_number {
                    return None;
                }
                let Some(first) = self.half.take().filter(|_| unit >= 0xdc00) else {
                    self.half = Some(unit);
                    return None;
                };
                let c = char::decode_utf16([first, unit]).next()?.ok()?;
                return Some(Event::Key(KeyEvent::new(KeyCode::Char(c), held)));
            }
            _ if by_number => KeyCode::Char(char::from_u32(unit.into())?),
            VK_SHIFT | VK_CONTROL | VK_MENU => return None,
            VK_BACK => KeyCode::Backspace,
            VK_ESCAPE => KeyCode::Esc,
            VK_RETURN => KeyCode::Enter,
            VK_F1..=VK_F24 => KeyCode::F((virtual_key - VK_F1 + 1) as u8),
            VK_LEFT => KeyCode::Left,
            VK_UP => KeyCode::Up,
            VK_RIGHT => KeyCode::Right,
            VK_DOWN => KeyCode::Down,
            VK_PRIOR => KeyCode::PageUp,
            VK_NEXT => KeyCode::PageDown,
            VK_HOME => KeyCode::Home,
            VK_END => KeyCode::End,
            VK_DELETE => KeyCode::Delete,
            VK_INSERT => KeyCode::Insert,
            VK_TAB if held.contains(KeyModifiers::SHIFT) => KeyCode::BackTab,
            VK_TAB => KeyCode::Tab,
            // With Control many keys type nothing, or a control character: which key was it?
            _ if unit < 0x20 => KeyCode::Char(named(record)?),
            _ => KeyCode::Char(char::from_u32(unit.into())?),
        };
        if down {
            self.half = None;
        }
        event(code)
    }

    /// `top`: the first row of the console's memory that its window shows.
    fn mouse(&mut self, record: &MOUSE_EVENT_RECORD, top: i16) -> Option<Event> {
        let place = |at: i16| u16::try_from(at).unwrap_or(0);
        let before = std::mem::replace(&mut self.buttons, record.dwButtonState & 7);
        // (of a wheel, how far it turned is in the upper half, with its sign)
        let turned = (record.dwButtonState as i32) >> 16;
        let kind = match record.dwEventFlags {
            0 | DOUBLE_CLICK => {
                let (bit, button) = BUTTONS.into_iter().find(|(bit, _)| (before ^ self.buttons) & bit != 0)?;
                if self.buttons & bit != 0 {
                    MouseEventKind::Down(button)
                } else {
                    MouseEventKind::Up(button)
                }
            }
            MOUSE_MOVED => match BUTTONS.into_iter().find(|(bit, _)| self.buttons & bit != 0) {
                Some((_, button)) => MouseEventKind::Drag(button),
                None => MouseEventKind::Moved,
            },
            MOUSE_WHEELED if turned > 0 => MouseEventKind::ScrollUp,
            MOUSE_WHEELED if turned < 0 => MouseEventKind::ScrollDown,
            MOUSE_HWHEELED if turned > 0 => MouseEventKind::ScrollRight,
            MOUSE_HWHEELED if turned < 0 => MouseEventKind::ScrollLeft,
            _ => return None,
        };
        let row = place(record.dwMousePosition.Y.saturating_sub(top));
        let column = place(record.dwMousePosition.X);
        Some(Event::Mouse(MouseEvent { kind, column, row, modifiers: modifiers(record.dwControlKeyState) }))
    }
}

/// What a key would type without Control or Alt, on the keyboard you use now.
fn named(record: &KEY_EVENT_RECORD) -> Option<char> {
    let keys = [0u8; 256];
    let mut units = [0u16; 16];
    // SAFETY: the buffers outlive the calls, with their true lengths. Without a window in front the
    // thread is 0, this one. (4: the keyboard's own state stays as it is.)
    let count = unsafe {
        let thread = GetWindowThreadProcessId(GetForegroundWindow(), std::ptr::null_mut());
        let layout = GetKeyboardLayout(thread);
        let (key, scan) = (record.wVirtualKeyCode.into(), record.wVirtualScanCode.into());
        ToUnicodeEx(key, scan, keys.as_ptr(), units.as_mut_ptr(), units.len() as i32, 4, layout)
    };
    let units = units.get(..usize::try_from(count).ok()?)?;
    let mut chars = char::decode_utf16(units.iter().copied());
    let (c, None) = (chars.next()?.ok()?, chars.next()) else { return None };
    let upper = (record.dwControlKeyState & SHIFT_PRESSED != 0) != (record.dwControlKeyState & CAPSLOCK_ON != 0);
    let mut other: Vec<char> = if upper { c.to_uppercase().collect() } else { c.to_lowercase().collect() };
    let one = other.len() == 1;
    other.pop().filter(|_| one).or(Some(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(virtual_key: u16, unit: u16, state: u32, down: bool) -> KEY_EVENT_RECORD {
        KEY_EVENT_RECORD {
            bKeyDown: down.into(),
            wRepeatCount: 1,
            wVirtualKeyCode: virtual_key,
            wVirtualScanCode: 0,
            uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
            dwControlKeyState: state,
        }
    }

    fn pressed(code: KeyCode, modifiers: KeyModifiers) -> Option<Event> {
        Some(Event::Key(KeyEvent::new(code, modifiers)))
    }

    #[test]
    fn letters_of_any_language() {
        let mut records = Records::default();
        for c in "aą2ž€中".chars() {
            assert_eq!(records.key(&record(0x41, c as u16, 0, true)), pressed(KeyCode::Char(c), KeyModifiers::NONE));
        }
        assert_eq!(records.key(&record(0x41, 'Š' as u16, SHIFT_PRESSED, true)), pressed(KeyCode::Char('Š'), KeyModifiers::SHIFT));
        // AltGr is Control and Alt.
        let alt_gr = KeyModifiers::CONTROL | KeyModifiers::ALT;
        let state = LEFT_CTRL_PRESSED | RIGHT_ALT_PRESSED;
        assert_eq!(records.key(&record(0x51, '@' as u16, state, true)), pressed(KeyCode::Char('@'), alt_gr));
    }

    #[test]
    fn a_character_in_two_halves() {
        let mut records = Records::default();
        let units: Vec<u16> = "😀".encode_utf16().collect();
        // Each half pressed and let go, or both pressed first.
        for order in [[(0, true), (0, false), (1, true), (1, false)], [(0, true), (1, true), (0, false), (1, false)]] {
            let heard: Vec<_> = order.into_iter().filter_map(|(half, down)| records.key(&record(0, units[half], 0, down))).collect();
            assert_eq!(heard, [Event::Key(KeyEvent::new(KeyCode::Char('😀'), KeyModifiers::NONE))]);
        }
        // Halves that do not belong together type nothing, and the next character is whole.
        for half in [units[1], units[0], units[0]] {
            assert_eq!(records.key(&record(0, half, 0, true)), None);
        }
        assert_eq!(records.key(&record(0, units[1], 0, true)), pressed(KeyCode::Char('😀'), KeyModifiers::NONE));
    }

    #[test]
    fn keys_that_are_no_letters() {
        let mut records = Records::default();
        for (virtual_key, code) in [
            (VK_RETURN, KeyCode::Enter),
            (VK_BACK, KeyCode::Backspace),
            (VK_ESCAPE, KeyCode::Esc),
            (VK_F1, KeyCode::F(1)),
            (VK_F24, KeyCode::F(24)),
            (VK_PRIOR, KeyCode::PageUp),
            (VK_TAB, KeyCode::Tab),
        ] {
            assert_eq!(records.key(&record(virtual_key, 0, 0, true)), pressed(code, KeyModifiers::NONE));
        }
        assert_eq!(records.key(&record(VK_TAB, 9, SHIFT_PRESSED, true)), pressed(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(records.key(&record(VK_SHIFT, 0, SHIFT_PRESSED, true)), None);
        assert_eq!(records.key(&record(VK_NUMPAD0 + 2, 0, LEFT_ALT_PRESSED, true)), None, "part of a number after Alt");
        // Ctrl-C types a control character, but is told by its key.
        let control_c = records.key(&record(0x43, 3, LEFT_CTRL_PRESSED, true));
        assert_eq!(control_c, pressed(KeyCode::Char('c'), KeyModifiers::CONTROL));
        let Some(Event::Key(let_go)) = records.key(&record(0x41, 'a' as u16, 0, false)) else { panic!() };
        assert_eq!(let_go.kind, KeyEventKind::Release);
    }

    #[test]
    fn the_mouse() {
        let mut records = Records::default();
        let mut mouse = |buttons: u32, flags| {
            let position = COORD { X: 5, Y: 103 };
            let record =
                MOUSE_EVENT_RECORD { dwMousePosition: position, dwButtonState: buttons, dwControlKeyState: 0, dwEventFlags: flags };
            records.mouse(&record, 100).map(|event| {
                let Event::Mouse(mouse) = event else { panic!("{event:?}") };
                assert_eq!((mouse.column, mouse.row), (5, 3));
                mouse.kind
            })
        };
        assert_eq!(mouse(1, 0), Some(MouseEventKind::Down(MouseButton::Left)));
        assert_eq!(mouse(1, MOUSE_MOVED), Some(MouseEventKind::Drag(MouseButton::Left)));
        assert_eq!(mouse(0, 0), Some(MouseEventKind::Up(MouseButton::Left)));
        assert_eq!(mouse(2, DOUBLE_CLICK), Some(MouseEventKind::Down(MouseButton::Right)));
        assert_eq!(mouse(0, 0), Some(MouseEventKind::Up(MouseButton::Right)));
        assert_eq!(mouse(0, MOUSE_MOVED), Some(MouseEventKind::Moved));
        assert_eq!(mouse(120 << 16, MOUSE_WHEELED), Some(MouseEventKind::ScrollUp));
        assert_eq!(mouse((-120i32 << 16) as u32, MOUSE_WHEELED), Some(MouseEventKind::ScrollDown));
    }
}
