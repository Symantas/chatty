// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What every process of Chatty gives up as it starts, so that a mistake in its own code is worth less.
//!
//! Someone who finds such a mistake first wants the processor to run what they sent. So from before its
//! first thread on, Chatty's memory can never become a program (`PR_SET_MDWE`), its own code can't be
//! replaced, unmapped or opened for writing (`mseal`), and the processor doesn't guess ahead in the two
//! ways that a process may refuse for itself, which could tell others what is in its memory.
//!
//! The programs that Chatty starts decide this for themselves: some, as those with a just-in-time
//! compiler, can't go without. (What refuses guessing goes on to them. It only makes them a little slower.)
#![allow(unsafe_code)]

use crate::integrity::proc;
use std::io::Error;
use std::sync::OnceLock;

/// Why code is not fixed.
#[derive(Debug, Clone)]
pub enum Open {
    /// This Linux can't do it yet.
    TooOld(&'static str),
    Failed(String),
}

/// Whether Chatty's code was sealed, or why not. Unset: nobody tried.
static SEALED: OnceLock<Result<(), Open>> = OnceLock::new();

/// Numbers from linux/prctl.h that not every version of the `libc` crate knows.
const PR_SET_SPECULATION_CTRL: libc::c_int = 53;
const SPECULATION: [libc::c_ulong; 2] = [0, 1]; // reads before a store that may change them, indirect branches
const PR_SPEC_FORCE_DISABLE: libc::c_ulong = 1 << 3;

/// What nobody passes in a call that takes five numbers.
const NONE: libc::c_ulong = 0;

/// To be called before there is a second thread: some of it counts only for threads that come later.
pub fn fix_code() {
    // SAFETY: plain numbers. A failure is seen by `code_is_fixed`, which asks the system.
    unsafe {
        let rules = libc::PR_MDWE_REFUSE_EXEC_GAIN | libc::PR_MDWE_NO_INHERIT;
        libc::prctl(libc::PR_SET_MDWE, libc::c_ulong::from(rules), NONE, NONE, NONE);
        for what in SPECULATION {
            libc::prctl(PR_SET_SPECULATION_CTRL, what, PR_SPEC_FORCE_DISABLE, NONE, NONE);
        }
    }
    let _ = SEALED.set(seal_own_code());
}

/// Whether the system keeps to it, or what is missing.
pub fn code_is_fixed() -> Result<(), Open> {
    // SAFETY: only asks, with plain numbers.
    let rules = unsafe { libc::prctl(libc::PR_GET_MDWE, NONE, NONE, NONE, NONE) };
    if rules < 0 || rules as libc::c_uint & libc::PR_MDWE_REFUSE_EXEC_GAIN == 0 {
        return Err(Open::TooOld("this Linux lets data become a program: only 6.6 and later can refuse that"));
    }
    SEALED.get().cloned().unwrap_or_else(|| Err(Open::Failed("Chatty's code was not sealed".into())))
}

/// Seal all of Chatty's own program that is not there to be written to.
fn seal_own_code() -> Result<(), Open> {
    let cannot = |e: Error| Open::Failed(format!("Chatty can't find its own code: {e}"));
    let own = proc::read_link("/proc/self/exe").map_err(cannot)?;
    let maps = proc::read("/proc/self/maps").map_err(cannot)?;
    let parts: Vec<_> = crate::integrity::parse_maps(&maps)
        .into_iter()
        .filter(|m| std::path::Path::new(&m.path) == own && !m.perms.contains('w'))
        .collect();
    if !parts.iter().any(|m| m.perms.contains('x')) {
        return Err(Open::Failed("Chatty can't find its own code".into()));
    }
    for part in parts {
        // SAFETY: takes nothing away from this program: it never changes or unmaps these parts of itself.
        if unsafe { libc::syscall(libc::SYS_mseal, part.start, part.end - part.start, NONE) } != 0 {
            let e = Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(libc::ENOSYS) => Open::TooOld("this Linux can't seal Chatty's code: only 6.10 and later can"),
                _ => Open::Failed(format!("the system does not seal Chatty's code: {e}")),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const CHILD: &str = "CHATTY_SANDBOX_CHILD";

    #[test]
    fn no_code_is_changed_or_added_once_it_is_fixed() {
        const NAME: &str = "sandbox::code::tests::no_code_is_changed_or_added_once_it_is_fixed";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap()).args(["--exact", NAME, "--nocapture"]).env(CHILD, "1").output();
            let output = output.unwrap();
            let said = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{said}{}", String::from_utf8_lossy(&output.stderr));
            return;
        }
        let page = 4096;
        let code = (fix_code as *const () as usize / page * page) as *mut libc::c_void;
        let (read, write, run) = (libc::PROT_READ, libc::PROT_WRITE, libc::PROT_EXEC);
        // SAFETY: a page of our own that nothing else uses, or a page of our code that is left as it is.
        let (data_runs, code_opens) = unsafe {
            let data = libc::mmap(std::ptr::null_mut(), page, read | write, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0);
            assert_ne!(data, libc::MAP_FAILED);
            (move || libc::mprotect(data, page, read | run) == 0, move || libc::mprotect(code, page, read | run) == 0)
        };
        assert!(code_is_fixed().is_err() && data_runs() && code_opens(), "that is how a program starts");
        fix_code();
        match code_is_fixed() {
            Ok(()) => {}
            Err(Open::TooOld(why)) => return eprintln!("skipped: {why}"),
            Err(Open::Failed(why)) => panic!("{why}"),
        }
        // SAFETY: as above.
        let fresh = unsafe {
            let fresh = libc::mmap(std::ptr::null_mut(), page, read | write, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0);
            libc::mprotect(fresh, page, read | run)
        };
        assert_ne!(fresh, 0, "data becomes a program");
        assert!(!code_opens(), "code can be opened");
        // What Chatty starts may still do as it likes.
        assert!(Command::new("/bin/sh").args(["-c", "exit 0"]).status().unwrap().success());
    }
}
