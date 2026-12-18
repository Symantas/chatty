// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A memory allocator that wipes memory as it is given back.
//!
//! Rust wipes Chatty's own secrets when they are dropped (see `crypto`), but
//! libraries make copies Chatty never sees: scrypt's working buffers, HMAC and
//! HKDF states, the standard input buffer that held a passphrase, a `String`
//! holding a PEM key. Once freed, those bytes stay in memory until something
//! else is written there, readable by whoever later gets a memory image (a
//! crash dump, a swap file, a debugger, a cold-boot attack).
//!
//! [`ZeroizingAlloc`] wraps another allocator (the system's, by default) and
//! overwrites every block with zeros before handing it back, including the old
//! block when a buffer grows and moves. It costs one `memset` per freed byte.
//!
//! It narrows what a later memory image holds; it does not stop someone who
//! can read the memory of the running process (see the README's threat model).
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};

/// Zeroes every block before passing it back to the allocator it wraps.
#[derive(Default, Clone, Copy, Debug)]
pub struct ZeroizingAlloc<A = System>(pub A);

/// Overwrite `len` bytes at `ptr` with zeros, in a way the compiler cannot remove.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes.
#[inline]
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: the caller guarantees `ptr..ptr + len` is writable.
    unsafe { std::ptr::write_bytes(ptr, 0, len) };
    keep_writes(ptr);
}

/// Tell the compiler that the memory at `ptr` may be read after this point,
/// so the zeros written just before (to memory about to be freed) are kept.
#[inline(always)]
fn keep_writes(ptr: *mut u8) {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64"))]
    // SAFETY: an empty assembly block; it only takes the pointer as an input
    // and, without `nomem`, the compiler must assume it reads that memory.
    unsafe {
        std::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64")))]
    {
        std::hint::black_box(ptr);
    }
}

// SAFETY: every method passes the request on to the wrapped allocator unchanged,
// and only writes zeros into a block it owns, before giving it back. `realloc`
// gets a new block from the wrapped allocator and copies, as GlobalAlloc's own
// default does, so the layout rules are the wrapped allocator's.
unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroizingAlloc<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees for `layout` are passed on.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as for `alloc`.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` is a live block of `layout.size()` bytes.
        unsafe {
            wipe(ptr, layout.size());
            self.0.dealloc(ptr, layout);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Never let the wrapped allocator move the data itself: it would free
        // the old block without wiping it. Shrinking in place would be safe,
        // but a smaller block is rare and copying keeps this simple.
        // SAFETY: the caller guarantees `layout.align()` and `new_size` make a
        // valid layout (GlobalAlloc::realloc's contract).
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has a non-zero size (the caller's contract).
        let new = unsafe { self.0.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: both blocks are live and distinct, each at least this long;
            // the old one is then wiped and given back with its own layout.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Records what each block holds when it is given back.
    #[derive(Default)]
    struct Spy {
        freed: RefCell<Vec<Vec<u8>>>,
    }

    // SAFETY: forwards to System; only reads blocks it is handed.
    unsafe impl GlobalAlloc for &Spy {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded unchanged.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` is live for `layout.size()` bytes until System frees it.
            unsafe {
                self.freed.borrow_mut().push(std::slice::from_raw_parts(ptr, layout.size()).to_vec());
                System.dealloc(ptr, layout);
            }
        }
    }

    #[test]
    fn freed_and_moved_blocks_are_wiped() {
        let spy = Spy::default();
        let alloc = ZeroizingAlloc(&spy);
        let layout = Layout::from_size_align(64, 8).unwrap();
        // SAFETY: a valid, non-zero layout; the block is used only within its size.
        unsafe {
            let block = alloc.alloc(layout);
            std::ptr::write_bytes(block, 0xAB, 64);
            let grown = alloc.realloc(block, layout, 4096);
            assert_eq!(*grown.add(63), 0xAB, "the data moves with the block");
            alloc.dealloc(grown, Layout::from_size_align(4096, 8).unwrap());
        }
        let freed = spy.freed.borrow();
        assert_eq!(freed.len(), 2); // the old block on the move, then the new one
        assert_eq!(freed[0].len(), 64);
        assert_eq!(freed[1].len(), 4096);
        assert!(freed.iter().all(|block| block.iter().all(|&b| b == 0)), "a block was given back holding data");
    }

    #[test]
    fn without_the_wrapper_freed_blocks_keep_their_data() {
        // Shows the spy sees what is left: the test above would fail without wiping.
        let spy = Spy::default();
        let layout = Layout::from_size_align(32, 8).unwrap();
        // SAFETY: as above.
        unsafe {
            let block = (&spy).alloc(layout);
            std::ptr::write_bytes(block, 0xCD, 32);
            (&spy).dealloc(block, layout);
        }
        assert!(spy.freed.borrow()[0].iter().all(|&b| b == 0xCD));
    }
}
