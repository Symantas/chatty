// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Windows says of this session and of the computer's sleep. No window is needed for it.
//!
//! Before the computer sleeps, Windows calls a function here and waits up to two seconds for it. Whether the session
//! is locked, or another user is in front, is asked once a second. The functions for both are looked up only here, in the
//! launcher, so that no other part of Chatty loads their DLLs.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::{size_of, transmute};
use std::ptr::null_mut;
use std::time::Duration;

use windows_sys::core::{s, w, BOOL, PCSTR, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{GetLastError, FARPROC, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Power::DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_INFO_CLASS, WTS_SESSIONSTATE_LOCK,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND, REGISTER_NOTIFICATION_FLAGS};

use super::{Asker, Seen, Session, Watching, Why};

/// Windows waits two seconds.
const LOCK_WITHIN: Duration = Duration::from_millis(1500);
/// How often the session is looked at.
const LOOK: Duration = Duration::from_secs(1);
/// So many times in a row Windows may say nothing of it.
const SILENT: u32 = 5;

type Register = unsafe extern "system" fn(REGISTER_NOTIFICATION_FLAGS, HANDLE, *mut *mut c_void) -> u32;
type Query = unsafe extern "system" fn(HANDLE, u32, WTS_INFO_CLASS, *mut PWSTR, *mut u32) -> BOOL;
type Free = unsafe extern "system" fn(*mut c_void);

fn find(dll: PCWSTR, name: PCSTR) -> Result<unsafe extern "system" fn() -> isize, String> {
    // SAFETY: both are texts that end with a zero, as the callers write them. The DLL is Windows' own, from its folder,
    // and is never let go.
    let found: FARPROC = unsafe {
        let dll = LoadLibraryExW(dll, null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if dll.is_null() {
            return Err(format!("Windows does not load what tells it (error {})", GetLastError()));
        }
        GetProcAddress(dll, name)
    };
    found.ok_or_else(|| "this Windows can't tell".into())
}

/// Ask Windows for this session.
struct Sessions {
    query: Query,
    free: Free,
}

impl Sessions {
    fn find() -> Result<Sessions, String> {
        let dll = w!("wtsapi32.dll");
        // SAFETY: these are the types of the two functions with these names.
        unsafe {
            Ok(Sessions {
                query: transmute::<unsafe extern "system" fn() -> isize, Query>(find(dll, s!("WTSQuerySessionInformationW"))?),
                free: transmute::<unsafe extern "system" fn() -> isize, Free>(find(dll, s!("WTSFreeMemory"))?),
            })
        }
    }

    fn look(&self) -> Result<Session, String> {
        let (mut answer, mut length): (PWSTR, u32) = (null_mut(), 0);
        // SAFETY: Windows writes where its answer is, and how long. That is read only if it is as long as what it should
        // be, whose fields may have any value, and is given back once.
        unsafe {
            if (self.query)(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut answer, &mut length) == 0 {
                return Err(format!("Windows does not say whether you locked it (error {})", GetLastError()));
            }
            if answer.is_null() {
                return Err("Windows does not say whether you locked it".into());
            }
            let info = (length as usize >= size_of::<WTSINFOEXW>()).then(|| answer.cast::<WTSINFOEXW>().read_unaligned());
            (self.free)(answer.cast());
            let info = info.filter(|info| info.Level == 1).ok_or("Windows does not say whether you locked it")?;
            Ok(session(info.Data.WTSInfoExLevel1.SessionState, info.Data.WTSInfoExLevel1.SessionFlags))
        }
    }
}

fn session(state: i32, flags: i32) -> Session {
    // (a session that has ended, or whose user is not in front, is another state than the active one)
    Session { locked: flags == WTS_SESSIONSTATE_LOCK as i32, in_front: state == WTSActive }
}

/// Have Windows call `sleeps` with `context` before the computer sleeps, for as long as this process runs.
fn before_sleep(asker: &'static Asker) -> Result<(), String> {
    // SAFETY: that is the type of the function with this name.
    let register = unsafe {
        transmute::<unsafe extern "system" fn() -> isize, Register>(find(w!("powrprof.dll"), s!("PowerRegisterSuspendResumeNotification"))?)
    };
    let context = std::ptr::from_ref(asker).cast_mut().cast();
    // (never given back, as Windows may read it for as long as it calls)
    let calls = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(sleeps), Context: context }));
    let mut registered = null_mut();
    // SAFETY: with this flag it takes a pointer to these parameters. They and the asker stay for good.
    match unsafe { register(DEVICE_NOTIFY_CALLBACK, std::ptr::from_mut(calls).cast(), &mut registered) } {
        0 => Ok(()),
        error => Err(format!("Windows does not say when the computer sleeps (error {error})")),
    }
}

unsafe extern "system" fn sleeps(asker: *const c_void, event: u32, _: *const c_void) -> u32 {
    if event == PBT_APMSUSPEND && !asker.is_null() {
        // SAFETY: what `before_sleep` gave: an asker that stays for good, and that threads can share.
        unsafe { &*asker.cast::<Asker>() }.lock(Why::Sleep, LOCK_WITHIN);
    }
    0
}

/// Have the key holder lock whenever Windows gives a reason, for as long as this process runs.
pub fn watch(asker: Asker) {
    let asker: &'static Asker = Box::leak(Box::new(asker));
    let sleep = before_sleep(asker);
    let sessions = Sessions::find();
    let (mut seen, mut silent, mut said) = (Seen::default(), 0, None);
    loop {
        let looked = sessions.as_ref().map_err(String::clone).and_then(Sessions::look);
        silent = if looked.is_ok() { 0 } else { silent + 1 };
        if let Some(why) = looked.as_ref().ok().and_then(|now| seen.look(*now)) {
            asker.lock(why, LOCK_WITHIN);
        }
        // (one that comes now and then is no news)
        if silent == 0 || silent >= SILENT || said.is_none() {
            let now = watching(sleep.clone().and(looked.map(drop)));
            if said.as_ref() != Some(&now) {
                asker.watching(now.clone());
                said = Some(now);
            }
        }
        std::thread::sleep(LOOK);
    }
}

fn watching(all: Result<(), String>) -> Watching {
    const STILL: &str = "Chatty still locks after a while without you, and once the clock shows that the computer slept";
    all.map_or_else(|why| Watching::Failed(format!("{why}. {STILL}")), |()| Watching::All)
}

/// Whether [`watch`] would work now.
pub fn could_watch() -> Watching {
    let sleep = find(w!("powrprof.dll"), s!("PowerRegisterSuspendResumeNotification")).map(drop);
    watching(sleep.and_then(|()| Sessions::find()?.look()).map(drop))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_locked_or_in_front_as_windows_says() {
        const UNLOCKED: i32 = 1;
        const DISCONNECTED: i32 = 4;
        assert_eq!(session(WTSActive, UNLOCKED), Session { locked: false, in_front: true });
        assert_eq!(session(WTSActive, 0), Session { locked: true, in_front: true });
        assert_eq!(session(WTSActive, -1), Session { locked: false, in_front: true }, "it does not know");
        assert_eq!(session(DISCONNECTED, UNLOCKED), Session { locked: false, in_front: false });
    }

    /// Windows calls the function in a thread of its own, and goes on once that has returned: the chats are locked then.
    #[test]
    fn the_computer_sleeps_only_once_chatty_is_locked() {
        use crate::triggers::KeyHolder;
        use std::sync::{Arc, Mutex};
        let (ours, theirs) = crate::parts::channel::pair().unwrap();
        let locked = Arc::new(Mutex::new(Vec::new()));
        let locks = locked.clone();
        std::thread::spawn(move || {
            let lock = |why| {
                std::thread::sleep(Duration::from_millis(100));
                locks.lock().unwrap().push(why);
                true
            };
            KeyHolder(theirs).answer(lock, |_| {});
        });
        let asker: &'static Asker = Box::leak(Box::new(Asker::once_it_can_lock(ours).unwrap()));
        let calls = |event| {
            // SAFETY: called as Windows does, with what `before_sleep` gives it.
            unsafe { sleeps(std::ptr::from_ref(asker).cast(), event, null_mut()) }
        };
        assert_eq!(calls(18), 0, "it wakes, which is no reason"); // PBT_APMRESUMEAUTOMATIC
        assert!(locked.lock().unwrap().is_empty());
        assert_eq!(calls(PBT_APMSUSPEND), 0);
        assert_eq!(*locked.lock().unwrap(), [Why::Sleep]);
    }

    /// Whatever this Windows can say, asking for it is no reason to lock, and a failure has words.
    #[test]
    fn windows_is_asked_and_what_it_can_not_say_is_told() {
        match could_watch() {
            Watching::All => {}
            Watching::Failed(why) => assert!(why.contains("Windows") && why.contains("still locks"), "{why}"),
            Watching::NotHere(why) => panic!("{why}"),
        }
    }
}
