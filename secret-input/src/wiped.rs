// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! Bytes that are overwritten wherever they were.

use zeroize::Zeroize;

/// A `Vec<u8>` that leaves nothing behind when it grows, shrinks or goes.
#[derive(Default)]
pub struct Wiped(Vec<u8>);

impl Wiped {
    pub fn with_capacity(capacity: usize) -> Wiped {
        Wiped(Vec::with_capacity(capacity))
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.0.len() + bytes.len() > self.0.capacity() {
            // By hand: a Vec that grows moves its bytes, and frees the old place as it is.
            let mut larger = Vec::with_capacity((self.0.len() + bytes.len()).max(2 * self.0.capacity()));
            larger.extend_from_slice(&self.0);
            std::mem::replace(&mut self.0, larger).zeroize();
        }
        self.0.extend_from_slice(bytes);
    }

    /// Drop the first `count` bytes.
    pub fn drop_front(&mut self, count: usize) {
        let left = self.0.len().saturating_sub(count);
        let from = self.0.len() - left;
        self.0.copy_within(from.., 0);
        self.0[left..].zeroize();
        self.0.truncate(left);
    }

    /// Drop all but the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        if count < self.0.len() {
            self.0[count..].zeroize();
            self.0.truncate(count);
        }
    }

    /// The text of it, with U+FFFD for what is no UTF-8.
    pub fn into_text(mut self) -> String {
        match String::from_utf8(std::mem::take(&mut self.0)) {
            Ok(text) => text,
            Err(e) => {
                let mut bytes = e.into_bytes();
                // At most three times as long (U+FFFD for each byte), so it never grows either.
                let mut text = String::with_capacity(3 * bytes.len());
                for part in bytes.utf8_chunks() {
                    text.push_str(part.valid());
                    if !part.invalid().is_empty() {
                        text.push(char::REPLACEMENT_CHARACTER);
                    }
                }
                bytes.zeroize();
                text
            }
        }
    }
}

impl std::ops::Deref for Wiped {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn what_was_dropped_is_overwritten() {
        let mut bytes = Wiped::with_capacity(16);
        bytes.push(b"a secret");
        bytes.drop_front(2);
        assert_eq!(&*bytes, b"secret");
        bytes.drop_front(100);
        assert!(bytes.is_empty());
        // SAFETY: within its capacity, and `push` wrote these eight bytes before.
        let left = unsafe { std::slice::from_raw_parts(bytes.0.as_ptr(), 8) };
        assert_eq!(left, [0; 8]);
    }

    #[test]
    fn it_grows_and_reads_as_text() {
        let mut bytes = Wiped::default();
        for _ in 0..100 {
            bytes.push("ąž😀".as_bytes());
        }
        assert_eq!(bytes.into_text(), "ąž😀".repeat(100));
        let mut bytes = Wiped::default();
        bytes.push(b"a\xffb\xc4");
        assert_eq!(bytes.into_text(), "a\u{fffd}b\u{fffd}");
    }
}
