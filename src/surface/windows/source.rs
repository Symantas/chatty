// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Whether a message is what the person did. Any program of theirs can post one that says so.

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::{GetCurrentInputMessageSource, IMO_HARDWARE, IMO_INJECTED, IMO_SYSTEM, INPUT_MESSAGE_SOURCE};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

/// Where the key, click or move comes from that is looked at now. None: another program made up the message.
/// Whether it is from a device of this computer: if not, a program pressed or moved it, as one for remote help does.
pub fn own() -> Option<bool> {
    #[cfg(test)]
    if tests::INPUT.get() {
        return Some(true);
    }
    let mut source = INPUT_MESSAGE_SOURCE::default();
    // SAFETY: the record may be written.
    if unsafe { GetCurrentInputMessageSource(&mut source) } == 0 {
        return None;
    }
    match source.originId {
        IMO_HARDWARE => Some(true),
        IMO_INJECTED | IMO_SYSTEM => Some(false),
        _ => None,
    }
}

/// Whether the window is in front: Windows says so, not a message.
pub fn is_front(window: HWND) -> bool {
    #[cfg(test)]
    if tests::FRONT.get() {
        return true;
    }
    // SAFETY: a plain call.
    unsafe { GetForegroundWindow() == window }
}

#[cfg(test)]
pub mod tests {
    use std::cell::Cell;

    thread_local! {
        /// Take posted keys and clicks on this thread for a person's.
        pub static INPUT: Cell<bool> = const { Cell::new(false) };
        /// This thread's window is in front.
        pub static FRONT: Cell<bool> = const { Cell::new(false) };
    }
}
