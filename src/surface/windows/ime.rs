// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What an input method writes, as the ones for Chinese and Japanese or the panel for emoji.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::Ime::{
    ImmGetCompositionStringW, ImmGetContext, ImmNotifyIME, ImmReleaseContext, CPS_CANCEL, GCS_RESULTSTR, HIMC, NI_COMPOSITIONSTR,
};
use zeroize::Zeroizing;

/// More at once is nobody's writing.
const MOST: usize = 64 << 10;

/// The text that it is done with. It is asked for this itself: the message that says so can be from anyone.
pub fn done(window: HWND) -> Option<Zeroizing<String>> {
    with(window, |ime| {
        // SAFETY: asked with no room, it only says how many bytes there are. Then it writes no more than there is room for.
        let units = unsafe {
            let long = usize::try_from(ImmGetCompositionStringW(ime, GCS_RESULTSTR, null_mut(), 0)).ok()?;
            let mut units = Zeroizing::new(vec![0u16; long.min(MOST) / 2]);
            let long = ImmGetCompositionStringW(ime, GCS_RESULTSTR, units.as_mut_ptr().cast(), (units.len() * 2) as u32);
            units.truncate(usize::try_from(long).ok()? / 2);
            units
        };
        Some(Zeroizing::new(String::from_utf16_lossy(&units)))
    })
}

/// Throw away what is being written.
pub fn cancel(window: HWND) {
    with(window, |ime| {
        // SAFETY: the window's own, held during the call.
        unsafe { ImmNotifyIME(ime, NI_COMPOSITIONSTR, CPS_CANCEL, 0) };
        Some(())
    });
}

fn with<T>(window: HWND, what: impl FnOnce(HIMC) -> Option<T>) -> Option<T> {
    // SAFETY: the window is ours. What it gives is given back.
    unsafe {
        let ime = ImmGetContext(window);
        if ime.is_null() {
            return None;
        }
        let given = what(ime);
        ImmReleaseContext(window, ime);
        given
    }
}
