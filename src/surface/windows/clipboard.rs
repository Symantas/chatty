// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The clipboard, as the window uses it: read only when you paste, and what Chatty puts there is taken away again.

use std::ptr::copy_nonoverlapping;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use zeroize::Zeroizing;

use crate::winapi::wide;

const CF_UNICODETEXT: u32 = 13;

/// Each of them, with a zero in it, keeps what is copied out of the clipboard's history or off your other devices
/// (Microsoft: "Cloud Clipboard and Clipboard History Formats").
const LEAVE_OUT: [&str; 3] = ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

/// Whether something that Chatty copied may still be on the clipboard.
///
/// Whether it is, the clipboard's owner tells: the window that emptied it last, as each program does before it puts
/// something there. The clipboard's sequence number is no sign of that: Microsoft lets it go up when a format is only
/// rendered, which happens when somebody pastes, and then the text would stay there for good.
#[derive(Default)]
pub struct Copied(bool);

impl Copied {
    /// Put `text` on the clipboard, out of its history and off your other devices. False if that did not work.
    pub fn put(&mut self, window: HWND, text: &str) -> bool {
        let Some(open) = Open::now(window) else { return false };
        if !open.empty() {
            return false;
        }
        // The text last: it is there only if it is left out of the history.
        self.0 = LEAVE_OUT.iter().all(|name| format(name).is_some_and(|format| open.give(format, &[0, 0])))
            && open.give(CF_UNICODETEXT, &lines_for_windows(text));
        self.0
    }

    /// Empty the clipboard, if nothing else was put on it since. If another program keeps it open, the next call tries
    /// again. Whether nothing of it is left there.
    pub fn take_back(&mut self, window: HWND) -> bool {
        if !self.0 {
            return true;
        }
        if let Some(open) = Open::now(window) {
            // SAFETY: only asks. While the clipboard is open for us, the answer stays true.
            let ours = unsafe { GetClipboardOwner() } == window;
            self.0 = ours && !open.empty();
        }
        !self.0
    }
}

/// The text on the clipboard. None: there is none, or it has more than `most` bytes.
pub fn read(window: HWND, most: usize) -> Option<Zeroizing<String>> {
    let _open = Open::now(window)?;
    // SAFETY: the clipboard is open, and stays so until the end of this function: so long the block is there. It is read
    // only while it is locked, and no further than it goes. Windows aligns blocks for more than a u16.
    unsafe {
        let block = GetClipboardData(CF_UNICODETEXT);
        if block.is_null() {
            return None;
        }
        let from = GlobalLock(block).cast::<u16>();
        if from.is_null() {
            return None;
        }
        let text = clean(std::slice::from_raw_parts(from, GlobalSize(block) / 2), most);
        GlobalUnlock(block);
        text
    }
}

/// The clipboard, open for us until dropped.
struct Open;

impl Open {
    fn now(window: HWND) -> Option<Open> {
        for wait in [0, 20, 40, 60, 80] {
            // (another program has it open)
            std::thread::sleep(Duration::from_millis(wait));
            // SAFETY: the window is the caller's, on this thread.
            if unsafe { OpenClipboard(window) } != 0 {
                return Some(Open);
            }
        }
        None
    }

    fn empty(&self) -> bool {
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() != 0 }
    }

    /// Give Windows a copy of `data` in `format`.
    fn give(&self, format: u32, data: &[u16]) -> bool {
        // SAFETY: the block is as long as `data`, written only while it is locked, and wiped and freed here unless Windows
        // took it over, which SetClipboardData does when it succeeds.
        unsafe {
            let block: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, size_of_val(data));
            if block.is_null() {
                return false;
            }
            let to = GlobalLock(block).cast::<u16>();
            if !to.is_null() {
                copy_nonoverlapping(data.as_ptr(), to, data.len());
                GlobalUnlock(block);
                if !SetClipboardData(format, block).is_null() {
                    return true;
                }
                let left = GlobalLock(block).cast::<u8>();
                if !left.is_null() {
                    crate::alloc::wipe(left, size_of_val(data));
                    GlobalUnlock(block);
                }
            }
            GlobalFree(block);
            false
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: this thread opened the clipboard, and gives it up once.
        unsafe { CloseClipboard() };
    }
}

fn format(name: &str) -> Option<u32> {
    let name = wide(name);
    // SAFETY: a NUL-terminated name that outlives the call.
    let format = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
    (format != 0).then_some(format)
}

/// `text` as Windows wants it on the clipboard: "\r\n" ends a line, and a NUL the text.
fn lines_for_windows(text: &str) -> Zeroizing<Vec<u16>> {
    let mut units = Zeroizing::new(Vec::with_capacity(2 * text.len() + 1));
    for unit in text.encode_utf16() {
        if unit == u16::from(b'\n') && units.last() != Some(&u16::from(b'\r')) {
            units.push(u16::from(b'\r'));
        }
        units.push(unit);
    }
    units.push(0);
    units
}

/// The text in `units` up to the first NUL, with "\n" at the end of lines and no control characters but that and "\t".
/// None: it has more than `most` bytes.
fn clean(units: &[u16], most: usize) -> Option<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    let mut before = '\0';
    for c in char::decode_utf16(units.iter().copied().take_while(|&unit| unit != 0)) {
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        match c {
            '\n' if before == '\r' => {}
            '\r' => text.push('\n'),
            '\n' | '\t' => text.push(c),
            _ if c.is_control() => {}
            _ => text.push(c),
        }
        if text.len() > most {
            return None;
        }
        before = c;
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::core::w;
    use windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable;
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};

    fn cleaned(text: &str, most: usize) -> Option<String> {
        clean(&text.encode_utf16().collect::<Vec<_>>(), most).map(|text| text.to_string())
    }

    #[test]
    fn pasted_text_has_plain_line_ends_and_no_control_characters() {
        assert_eq!(cleaned("a\r\nb\rc\nd\r\r\n\te", 99).unwrap(), "a\nb\nc\nd\n\n\te");
        assert_eq!(cleaned("a\u{1b}[31m\u{7}\u{7f}\u{9b}b", 99).unwrap(), "a[31mb");
        assert_eq!(cleaned("until here\0not this", 99).unwrap(), "until here");
        assert_eq!(cleaned("", 0).unwrap(), "");
        assert_eq!(*clean(&[0x61, 0xd83d, 0x62, 0xde00], 99).unwrap(), "a\u{fffd}b\u{fffd}");
    }

    #[test]
    fn pasted_text_may_have_just_so_many_bytes() {
        assert_eq!(cleaned("ž😀", 6).unwrap(), "ž😀");
        assert_eq!(cleaned("ž😀", 5), None);
        assert_eq!(cleaned("a\r\nb", 3).unwrap(), "a\nb", "what is left out does not count");
    }

    #[test]
    fn copied_lines_end_as_windows_wants() {
        assert_eq!(*lines_for_windows("a\nb\r\n\n"), wide("a\r\nb\r\n\r\n"));
    }

    /// The real clipboard, so only on GitHub's machines or when asked for. All in one test: there is one clipboard.
    #[test]
    fn a_copy_stays_out_of_the_history_and_only_it_is_taken_back() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() && std::env::var_os("CHATTY_TEST_CLIPBOARD").is_none() {
            return;
        }
        // SAFETY: a message-only window of a class that Windows brings needs nothing else.
        let new = || unsafe { CreateWindowExW(0, w!("STATIC"), null(), 0, 0, 0, 0, 0, HWND_MESSAGE, null_mut(), null_mut(), null()) };
        // SAFETY: only asks whether the clipboard has a format.
        let there = |name: &str| unsafe { IsClipboardFormatAvailable(format(name).unwrap()) != 0 };
        let (ours, other) = (new(), new());
        assert!(!ours.is_null() && !other.is_null());
        let text = |most| read(ours, most).map(|text| text.to_string());

        let mut copied = Copied::default();
        assert!(copied.put(ours, "chatty2.žalias\n😀"));
        assert!(LEAVE_OUT.iter().all(|name| there(name)));
        assert_eq!(text(99).unwrap(), "chatty2.žalias\n😀");
        assert_eq!(text(20).unwrap().len(), 20);
        assert_eq!(text(19), None);

        // Another program pastes it, in a format that Windows has to make first.
        let open = Open::now(other).unwrap();
        // SAFETY: the clipboard is open; 1 is CF_TEXT.
        assert!(!unsafe { GetClipboardData(1) }.is_null());
        drop(open);
        copied.take_back(ours);
        assert_eq!(text(99), None);
        assert!(!there(LEAVE_OUT[0]));

        assert!(copied.put(ours, "first"));
        assert!(Copied::default().put(other, "what you copied since"));
        copied.take_back(ours);
        assert_eq!(text(99).unwrap(), "what you copied since", "that stays");
        assert!(!copied.0, "and is not looked at again");

        // While another program has the clipboard open, nothing works, and nothing is forgotten.
        assert!(copied.put(ours, "second"));
        let (opened, wait) = std::sync::mpsc::channel();
        let (done, end) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let open = Open::now(null_mut()).unwrap();
            opened.send(()).unwrap();
            let _ = end.recv();
            drop(open);
        });
        wait.recv().unwrap();
        assert!(!copied.put(ours, "third"));
        assert_eq!(text(99), None);
        copied.take_back(ours);
        drop(done);
        holder.join().unwrap();
        assert_eq!(text(99).unwrap(), "second");
        copied.take_back(ours);
        assert_eq!(text(99), None);

        // SAFETY: the windows were made here, and are used no more.
        unsafe {
            DestroyWindow(ours);
            DestroyWindow(other);
        }
    }
}
