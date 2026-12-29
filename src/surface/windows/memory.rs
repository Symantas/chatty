// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What a message points to. Any program can post one with a number of its own there, so it is looked at first.

use std::ffi::{c_void, OsString};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::System::Memory::{
    GlobalLock, GlobalSize, GlobalUnlock, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE,
};
use windows_sys::Win32::UI::Shell::{DragFinish, DROPFILES, HDROP};

/// The most memory that the names of one drop may take.
const MOST_NAMES: usize = 4 << 20;
/// So many files of one drop are looked at: one is taken, and with a second one the window says so.
const MOST_FILES: usize = 2;

fn about(at: *const c_void) -> Option<MEMORY_BASIC_INFORMATION> {
    // SAFETY: a record of numbers, which may be written, with its true size. Of the address only the number is used.
    let (length, about) = unsafe {
        let mut about: MEMORY_BASIC_INFORMATION = zeroed();
        (VirtualQuery(at, &mut about, size_of::<MEMORY_BASIC_INFORMATION>()), about)
    };
    (length != 0 && about.State == MEM_COMMIT).then_some(about)
}

/// Whether this is memory of the program's own, with room for `size` bytes, that can be read and written. Other programs
/// know the addresses only of what Windows has at the same place in all of them, and that is not among it.
fn is_ours(at: *const c_void, size: usize) -> bool {
    about(at).is_some_and(|about| {
        let left = (about.BaseAddress as usize).saturating_add(about.RegionSize).saturating_sub(at as usize);
        about.Type == MEM_PRIVATE && about.Protect == PAGE_READWRITE && size <= left
    })
}

/// The record at the end of `long`, if there can be one.
pub fn record<T>(long: isize) -> Option<*mut T> {
    let record = long as *mut T;
    (!record.is_null() && record.is_aligned() && is_ours(record.cast(), size_of::<T>())).then_some(record)
}

/// Whether `long` can be a function to call.
pub fn is_code(long: isize) -> bool {
    const RUNS: u32 = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    about(long as *const c_void).is_some_and(|about| about.Type == MEM_IMAGE && about.Protect & RUNS != 0)
}

/// The first files of a drop, which is over then. Another program makes it, so nothing in it is believed.
pub fn dropped(drop: HDROP) -> Vec<PathBuf> {
    if !is_ours(drop, 1) {
        return Vec::new();
    }
    // SAFETY: Windows says how large the memory is, 0 if it is none, and it is copied while it is held. After it is given
    // back it is not used.
    let all = unsafe {
        let size = GlobalSize(drop);
        if !(size_of::<DROPFILES>()..=MOST_NAMES).contains(&size) {
            return Vec::new();
        }
        let start = GlobalLock(drop).cast::<u8>();
        if start.is_null() {
            return Vec::new();
        }
        let all = std::slice::from_raw_parts(start, size).to_vec();
        GlobalUnlock(drop);
        DragFinish(drop);
        all
    };
    names(&all).into_iter().map(|name| OsString::from_wide(&name).into()).collect()
}

/// The names in the bytes of a drop: a head that says where they begin, each with a zero at its end, and one more after all.
fn names(all: &[u8]) -> Vec<Vec<u16>> {
    let number = |at: usize| all.get(at..at + 4).map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]]));
    // (without letters of 16 bits it is from a program older than Windows XP)
    let (Some(start), Some(1..)) = (number(0), number(size_of::<DROPFILES>() - 4)) else { return Vec::new() };
    let units: Vec<u16> = all.get(start as usize..).unwrap_or_default().as_chunks().0.iter().map(|two| u16::from_le_bytes(*two)).collect();
    let mut names: Vec<_> = units.split(|unit| *unit == 0).map(<[u16]>::to_vec).collect();
    names.pop(); // (what has no zero at its end is no name)
    names.into_iter().take_while(|name| !name.is_empty()).take(MOST_FILES).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    fn bytes(start: u32, wide: u32, names: &str) -> Vec<u8> {
        let head = [start, 0, 0, 0, wide].map(u32::to_le_bytes).concat();
        head.into_iter().chain(names.encode_utf16().flat_map(u16::to_le_bytes)).collect()
    }

    #[test]
    fn a_drop_has_the_names_that_are_whole_and_no_more() {
        let of = |all: &[u8]| names(all).iter().map(|name| String::from_utf16(name).unwrap()).collect::<Vec<_>>();
        assert_eq!(of(&bytes(20, 1, "C:\\ž.txt\0\0")), ["C:\\ž.txt"]);
        assert_eq!(of(&bytes(20, 1, "a\0b\0c\0\0")), ["a", "b"]);
        assert_eq!(of(&bytes(22, 1, "xa\0\0y\0")), ["a"]);
        for (start, wide, text) in
            [(20, 1, "a"), (20, 1, ""), (20, 1, "\0a\0\0"), (20, 0, "a\0\0"), (99, 1, "a\0\0"), (u32::MAX, 1, "a\0\0")]
        {
            assert_eq!(of(&bytes(start, wide, text)), [""; 0], "{start} {wide} {text:?}");
        }
        for length in 0..20 {
            assert_eq!(of(&bytes(20, 1, "")[..length]), [""; 0]);
        }
    }

    #[test]
    fn a_made_up_address_is_never_read() {
        let mut here = 5u64;
        assert_eq!(record::<u64>((&raw mut here) as isize), Some(&raw mut here));
        assert_eq!(record::<u64>((&raw mut here) as isize + 1), None);
        // (0x7ffe0000: a page of Windows' own that every program can read)
        let made_up =
            [0, 1, 8, 0xd838, 0x7ffe_0000, 0x7fff_7ff8, isize::MIN, isize::MAX - 7, is_ours as fn(_, _) -> _ as usize as isize & !7];
        for long in made_up {
            assert_eq!(record::<u64>(long), None, "{long:x}");
            assert!(dropped(long as HDROP).is_empty(), "{long:x}");
        }
        assert!(dropped(null_mut()).is_empty());
        assert!(is_code(is_code as fn(_) -> _ as usize as isize));
        assert!(!is_code((&raw mut here) as isize) && !is_code(0) && !is_code(0x7fff_7fff));
    }
}
