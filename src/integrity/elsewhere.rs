// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The look at the other programs on this computer, where another part of Chatty does it.
//!
//! The process with your keys can't look at other programs once it is limited to what it needs (see
//! `crate::parts`). The launcher does, as often as the watchdog looks, and says each time what it found, also if
//! that is nothing. What Chatty does about it is decided here, as ever. If it says nothing for too long,
//! that counts as a watchdog that was stopped (`heartbeat`).

use super::*;

/// Held for each look. So [`others_are_looked_at`] comes between two of them.
pub(super) static LOOKING: Mutex<()> = Mutex::new(());

/// Whether another part looks.
static LOOKS: AtomicBool = AtomicBool::new(false);

pub(super) fn looks() -> bool {
    LOOKS.load(Ordering::SeqCst)
}

/// The known tools that run now. It looks again for this: one may have started, or ended, since its last look.
pub(super) fn tools_seen() -> Option<Findings> {
    #[cfg(any(target_os = "linux", windows))]
    let found = crate::parts::launcher::does_the_rest().map_or_else(|| Ok(tools::running()), |launcher| launcher.look());
    #[cfg(not(any(target_os = "linux", windows)))]
    let found = Ok::<_, String>(tools::running());
    Findings::new(found.unwrap_or_else(|why| vec![Finding::Blinded(why)]))?.at_least(Strength::Lock)
}

/// From now on this process looks at none of them. No look is under way any more when this returns.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn others_are_looked_at() {
    let _none = lock(&LOOKING);
    heartbeat::others_seen();
    LOOKS.store(true, Ordering::SeqCst);
}

/// Another look was made, and found this.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn seen_of_others(findings: Vec<Finding>) {
    heartbeat::others_seen();
    if let Some(findings) = Findings::new(findings) {
        respond::respond(&findings);
    }
}

/// Look at the other programs: which tools run, and who has the memory of one of `parts` open, which are the
/// processes of this Chatty.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn look_at_others(parts: &[u32]) -> Vec<Finding> {
    if allow_debugging() {
        return Vec::new();
    }
    #[cfg_attr(windows, allow(unused_mut))]
    let mut found = tools::running();
    #[cfg(windows)]
    let _ = parts; // (there the key holder still looks itself)
    #[cfg(target_os = "linux")]
    match linux::holders_of(parts) {
        Ok(holders) => found.extend(holders.into_iter().map(Finding::ForeignAccess)),
        Err(why) => found.push(Finding::Blinded(why)),
    }
    found
}
