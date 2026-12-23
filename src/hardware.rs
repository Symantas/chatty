// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Noticing hardware that can spy on this computer.
//!
//! Every other check looks at programs. A device needs none: a card in a PCI
//! Express or Thunderbolt slot can read all of the computer's memory by itself
//! (DMA, "direct memory access"), Chatty's keys included, and a gadget that
//! says it is a keyboard can type commands as if it were you. Once you allow
//! it (the first run asks, `chatty guard devices on` or `off` changes it), the watchdog (`integrity`) also asks the
//! system which such devices there are, every two seconds while Chatty is open:
//!
//! * **a known memory-reading board**, there from the start or plugged in: one
//!   that still carries the identity such boards are sold with. Chatty wipes
//!   its keys and stops;
//! * **any new PCI device** while Chatty is open. Where the system confines
//!   devices to memory of their own (an IOMMU: Kernel DMA Protection on
//!   Windows), Chatty tells you. Where it is known not to, the new device can
//!   already read everything, so Chatty wipes its keys and stops;
//! * **a new keyboard**: Chatty tells you, and goes on.
//!
//! What was there when the watch began is taken as yours, and so is a device
//! that was unplugged and comes back.
//!
//! This is the user-mode part of what anti-cheat drivers such as Riot
//! Vanguard do, without a driver, and it is weaker: it sees what the system
//! lists. A board that poses as an ordinary network card and was put in while
//! the computer was off looks like a network card. Against those, only the
//! IOMMU helps, which is why `chatty guard` shows whether it is on
//! ([`safeguards`]). Nothing seen here is stored or leaves the computer.

pub use crate::integrity::take_notices;
use crate::integrity::{tell, Finding};
use crate::protocol::printable;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Pci,
    Keyboard,
}

/// Whether the system keeps a device out of the rest of the memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confined {
    Yes,
    No,
    Unknown,
}

/// A device present now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub kind: Kind,
    /// What it says it is. Two devices of the same model have the same.
    pub model: String,
    /// PCI vendor and device numbers.
    pub pci: Option<(u16, u16)>,
    pub confined: Confined,
}

/// PCI (vendor, device) numbers of boards made to read memory, as sold.
/// Changing them is easy, so this only catches those nobody bothered to disguise.
const MEMORY_READERS: &[((u16, u16), &str)] = &[((0x10ee, 0x0666), "a PCILeech memory-reading board")];

/// The most devices of each model seen at once since the watch began.
type Seen = HashMap<(Kind, String), usize>;

/// What was seen; None while Chatty may not look at devices.
static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

/// Allow the watchdog to look at this computer's devices, or stop it doing so.
/// Needs your permission. Those there now are taken as yours.
pub fn watch(allowed: bool) {
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if !allowed {
        *seen = None;
    } else if seen.is_none() {
        *seen = Some(count(&devices()));
        drop(seen);
        if safeguards().iter().any(|s| s.name == DRIVER_CHECKS && s.on == Some(false)) {
            tell(
                "this computer accepts drivers nobody has checked (test mode or a kernel debugger). Such a driver can read Chatty's memory"
                    .into(),
            );
        }
    }
}

pub fn watching() -> bool {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Look once, if allowed.
pub(crate) fn check() -> Vec<Finding> {
    let mut guard = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().map_or_else(Vec::new, |seen| judge(&devices(), seen))
}

fn count(devices: &[Device]) -> Seen {
    let mut seen = Seen::new();
    for d in devices {
        *seen.entry((d.kind, d.model.clone())).or_default() += 1;
    }
    seen
}

/// What `now` means after `seen`, which it updates.
fn judge(now: &[Device], seen: &mut Seen) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_reader = |d: &Device, id: &(u16, u16)| d.pci.as_ref() == Some(id);
    for (id, name) in MEMORY_READERS {
        match now.iter().filter(|d| is_reader(d, id)).count() {
            0 => {}
            number => findings.push(Finding::Hardware(format!("{name} is connected to this computer{}", times(number)))),
        }
    }
    let mut new = Vec::new();
    for ((kind, model), number) in count(now) {
        let before = seen.entry((kind, model.clone())).or_default();
        // Of several of this model, the least confined counts: which one is new is not known.
        let of_model = || now.iter().filter(|d| d.kind == kind && d.model == model);
        if number <= *before || of_model().any(|d| MEMORY_READERS.iter().any(|(id, _)| is_reader(d, id))) {
            continue;
        }
        let shown = format!("{}{}", printable(&model, 60), times(number - *before)); // a device chooses its own name
        *before = number;
        new.push(match kind {
            Kind::Keyboard => Finding::NewDevice(format!(
                "a new keyboard was connected: {shown}. If that was not you, unplug it: some gadgets pose as a keyboard to type commands"
            )),
            Kind::Pci if of_model().any(|d| d.confined == Confined::No) => Finding::Hardware(format!(
                "a new device was connected ({shown}), and this computer does not stop devices from reading all of its memory. \
                 If you connected it yourself, just open Chatty again"
            )),
            Kind::Pci => {
                let limit = if of_model().all(|d| d.confined == Confined::Yes) {
                    "This computer keeps it out of Chatty's memory"
                } else {
                    "It may be able to read this computer's memory"
                };
                Finding::NewDevice(format!("a new device was connected: {shown}. {limit}. If that was not you, unplug it and close Chatty"))
            }
        });
    }
    new.sort_by_key(ToString::to_string);
    findings.extend(new);
    findings
}

/// Two of the same are told as two.
fn times(number: usize) -> String {
    if number > 1 {
        format!(" ({number} of them)")
    } else {
        String::new()
    }
}

/// A protection of this computer that Chatty relies on but cannot turn on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Safeguard {
    pub name: &'static str,
    /// None: this system does not say.
    pub on: Option<bool>,
    /// What it does, for you.
    pub why: &'static str,
    /// How to turn it on.
    pub how: &'static str,
}

const DRIVER_CHECKS: &str = "Driver checks";

/// The state of this computer's own protections, for `chatty guard`.
pub fn safeguards() -> Vec<Safeguard> {
    let state = imp::state();
    let windows = cfg!(windows);
    let mut all = vec![
        Safeguard {
            name: if windows { "Kernel DMA Protection" } else { "IOMMU" },
            on: state.devices_confined,
            why: "keeps plugged-in devices from reading all of the memory",
            how: if windows {
                "turn on VT-d (Intel) or IOMMU (AMD) in the BIOS settings; some computers do not support it"
            } else {
                "turn on VT-d (Intel) or IOMMU (AMD) in the BIOS settings"
            },
        },
        Safeguard {
            name: "Secure Boot",
            on: state.secure_boot,
            why: "lets only signed systems start, not one changed to spy on you",
            how: "turn it on in the BIOS settings",
        },
        Safeguard {
            name: DRIVER_CHECKS,
            on: state.driver_checks,
            why: "keeps out drivers nobody signed, which could read everything",
            how: if windows {
                "in a terminal opened as administrator: bcdedit /set testsigning off and bcdedit /debug off, then restart"
            } else {
                "turn on Secure Boot, which locks the kernel down on most distributions"
            },
        },
    ];
    if windows {
        all.push(Safeguard {
            name: "Memory integrity",
            on: state.memory_integrity,
            why: "keeps even a bad driver from changing Windows' own code",
            how: "Windows Security, Device security, Core isolation details",
        });
    }
    all
}

#[derive(Default)]
struct SystemState {
    devices_confined: Option<bool>,
    secure_boot: Option<bool>,
    driver_checks: Option<bool>,
    #[cfg_attr(not(windows), allow(dead_code))]
    memory_integrity: Option<bool>,
}

fn devices() -> Vec<Device> {
    imp::devices()
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn read(path: impl AsRef<Path>) -> Option<String> {
        fs::read_to_string(path).ok().map(|text| text.trim().to_owned())
    }

    fn entries(path: &str) -> impl Iterator<Item = std::path::PathBuf> {
        fs::read_dir(path).into_iter().flatten().filter_map(|e| Some(e.ok()?.path()))
    }

    fn hex16(path: impl AsRef<Path>) -> Option<u16> {
        u16::from_str_radix(read(path)?.trim_start_matches("0x"), 16).ok()
    }

    /// A device's IOMMU group: "DMA" kinds confine it, "identity" passes everything through.
    pub fn confinement(group_type: Option<&str>, iommu: bool) -> Confined {
        match group_type {
            Some(kind) if kind.starts_with("DMA") => Confined::Yes,
            Some("identity") => Confined::No,
            None if !iommu => Confined::No,
            _ => Confined::Unknown,
        }
    }

    /// Whether these key capabilities (sysfs: hex words, the highest keys first)
    /// are a keyboard's: they include every letter. Power buttons, mice and
    /// headsets have keys too, but not those.
    pub fn types_letters(capabilities: &str) -> bool {
        const LETTERS: [std::ops::RangeInclusive<u32>; 3] = [16..=25, 30..=38, 44..=50]; // Q-P, A-L, Z-M
        let Some(low) = capabilities.split_whitespace().last().and_then(|w| u64::from_str_radix(w, 16).ok()) else { return false };
        // On 32-bit systems a word holds fewer keys: enough of them are in the first.
        let bits = if usize::BITS == 64 { 64 } else { 32 };
        LETTERS.into_iter().flatten().filter(|&key| key < bits).all(|key| low >> key & 1 == 1)
    }

    pub fn devices() -> Vec<Device> {
        let iommu = entries("/sys/class/iommu").next().is_some();
        let pci = entries("/sys/bus/pci/devices").filter_map(|dir| {
            let id = (hex16(dir.join("vendor"))?, hex16(dir.join("device"))?);
            let confined = confinement(read(dir.join("iommu_group/type")).as_deref(), iommu);
            Some(Device { kind: Kind::Pci, model: format!("PCI {:04x}:{:04x}", id.0, id.1), pci: Some(id), confined })
        });
        let keyboards = entries("/sys/class/input").filter_map(|dir| {
            if !types_letters(&read(dir.join("capabilities/key"))?) {
                return None;
            }
            let id = |name: &str| read(dir.join("id").join(name)).unwrap_or_default();
            let model = format!("{} ({}:{})", read(dir.join("name")).unwrap_or_default(), id("vendor"), id("product"));
            Some(Device { kind: Kind::Keyboard, model, pci: None, confined: Confined::Unknown })
        });
        pci.chain(keyboards).collect()
    }

    pub fn state() -> SystemState {
        let groups: Vec<_> = entries("/sys/kernel/iommu_groups").filter_map(|g| read(g.join("type"))).collect();
        let devices_confined = if entries("/sys/class/iommu").next().is_none() {
            Path::new("/sys/class").exists().then_some(false)
        } else if groups.is_empty() {
            None
        } else {
            Some(groups.iter().all(|kind| kind.starts_with("DMA")))
        };
        // The EFI variable: four bytes of attributes, then the value.
        let secure_boot = fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .ok()
            .and_then(|bytes| bytes.get(4).map(|&on| on == 1));
        let driver_checks = read("/sys/kernel/security/lockdown").map(|modes| !modes.contains("[none]"));
        SystemState { devices_confined, secure_boot, driver_checks, memory_integrity: None }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::*;
    use crate::winapi::*;

    /// What Windows can be asked about itself (most of it missing in windows-sys).
    const KERNEL_DEBUGGER: SYSTEM_INFORMATION_CLASS = 35;
    const CODE_INTEGRITY: SYSTEM_INFORMATION_CLASS = SystemCodeIntegrityInformation;
    const SECURE_BOOT: SYSTEM_INFORMATION_CLASS = 145;
    const DMA_GUARD_POLICY: SYSTEM_INFORMATION_CLASS = 202;

    /// One of those answers, `N` bytes long.
    fn query<const N: usize>(class: SYSTEM_INFORMATION_CLASS) -> Option<[u8; N]> {
        #[repr(align(8))]
        struct Aligned<const N: usize>([u8; N]);
        let mut out = Aligned([0u8; N]);
        // CodeIntegrity wants its own length in the first word.
        if class == CODE_INTEGRITY {
            out.0[0] = N as u8;
        }
        let mut returned = 0;
        // SAFETY: the call writes at most N bytes into our buffer.
        let status = unsafe { NtQuerySystemInformation(class, out.0.as_mut_ptr().cast(), N as u32, &mut returned) };
        (status >= 0).then_some(out.0)
    }

    /// The ids of the devices present now that `filter` picks.
    fn ids(filter: &str, flags: u32) -> Vec<String> {
        let filter = wide(filter);
        let flags = flags | CM_GETIDLIST_FILTER_PRESENT;
        for _ in 0..4 {
            let mut length = 0;
            // SAFETY: a NUL-terminated filter in, a length out.
            if unsafe { CM_Get_Device_ID_List_SizeW(&mut length, filter.as_ptr(), flags) } != CR_SUCCESS {
                return Vec::new();
            }
            let mut buffer = vec![0u16; length as usize + 1024]; // room for one plugged in just now
                                                                 // SAFETY: the call writes at most `buffer.len()` characters.
            match unsafe { CM_Get_Device_ID_ListW(filter.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32, flags) } {
                CR_SUCCESS => {
                    return buffer.split(|&c| c == 0).filter(|id| !id.is_empty()).map(String::from_utf16_lossy).collect();
                }
                CR_BUFFER_SMALL => continue,
                _ => break,
            }
        }
        Vec::new()
    }

    /// `PCI\VEN_10EE&DEV_0666&SUBSYS_...\4&1234` without the last part, which
    /// says where it is plugged in, not what it is.
    pub fn model(id: &str) -> String {
        id.rsplit_once('\\').map_or(id, |(model, _)| model).to_uppercase()
    }

    pub fn pci_numbers(id: &str) -> Option<(u16, u16)> {
        let number = |key: &str| {
            let at = id.find(key)? + key.len();
            u16::from_str_radix(id.get(at..at + 4)?, 16).ok()
        };
        Some((number("VEN_")?, number("DEV_")?))
    }

    fn dma_guard() -> Option<bool> {
        query::<1>(DMA_GUARD_POLICY).map(|[on]| on != 0)
    }

    pub fn devices() -> Vec<Device> {
        const KEYBOARDS: &str = "{4d36e96b-e325-11ce-bfc1-08002be10318}";
        let confined = match dma_guard() {
            Some(true) => Confined::Yes,
            Some(false) => Confined::No,
            None => Confined::Unknown,
        };
        let pci = ids("PCI", CM_GETIDLIST_FILTER_ENUMERATOR).into_iter().map(|id| {
            let model = model(&id);
            Device { kind: Kind::Pci, pci: pci_numbers(&model), model, confined }
        });
        let keyboards = ids(KEYBOARDS, CM_GETIDLIST_FILTER_CLASS).into_iter().map(|id| Device {
            kind: Kind::Keyboard,
            model: model(&id),
            pci: None,
            confined: Confined::Unknown,
        });
        pci.chain(keyboards).collect()
    }

    pub fn state() -> SystemState {
        const ENABLED: u32 = 0x1;
        const TEST_SIGNING: u32 = 0x2;
        const MEMORY_INTEGRITY: u32 = 0x400;
        let code = query::<8>(CODE_INTEGRITY).map(|b| u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
        // [enabled, not present]
        let debugger = query::<2>(KERNEL_DEBUGGER).is_some_and(|[enabled, absent]| enabled != 0 && absent == 0);
        SystemState {
            devices_confined: dma_guard(),
            secure_boot: query::<2>(SECURE_BOOT).map(|[on, _]| on != 0),
            driver_checks: code.map(|c| c & ENABLED != 0 && c & TEST_SIGNING == 0 && !debugger),
            memory_integrity: code.map(|c| c & MEMORY_INTEGRITY != 0),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::*;

    pub fn devices() -> Vec<Device> {
        Vec::new()
    }

    pub fn state() -> SystemState {
        SystemState::default()
    }
}

/// Whether this system tells Chatty about its devices.
pub fn supported() -> bool {
    cfg!(any(target_os = "linux", windows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::Strength;

    fn pci(vendor: u16, device: u16, confined: Confined) -> Device {
        Device { kind: Kind::Pci, model: format!("PCI {vendor:04x}:{device:04x}"), pci: Some((vendor, device)), confined }
    }

    fn keyboard(name: &str) -> Device {
        Device { kind: Kind::Keyboard, model: name.into(), pci: None, confined: Confined::Unknown }
    }

    #[test]
    fn what_was_there_or_comes_back_is_not_news() {
        let here = [pci(0x8086, 1, Confined::No), keyboard("mine")];
        let mut seen = count(&here);
        assert_eq!(judge(&here, &mut seen), []);
        assert_eq!(judge(&[], &mut seen), []); // unplugged
        assert_eq!(judge(&here, &mut seen), []); // and back
    }

    #[test]
    fn a_new_keyboard_is_told_once_even_one_posing_as_yours() {
        let mut seen = count(&[keyboard("mine")]);
        let found = judge(&[keyboard("mine"), keyboard("mine")], &mut seen);
        assert!(matches!(&found[..], [Finding::NewDevice(text)] if text.contains("new keyboard")), "{found:?}");
        assert_eq!(judge(&[keyboard("mine"), keyboard("mine")], &mut seen), []);
        // It chooses its own name: nothing in it reaches the terminal as a command.
        let found = judge(&[keyboard("x\x1b[2J\u{202e}y")], &mut seen);
        assert!(!found[0].to_string().contains(['\x1b', '\u{202e}']), "{found:?}");
    }

    #[test]
    fn a_new_pci_device_stops_chatty_only_where_it_can_read_everything() {
        let old = pci(0x8086, 1, Confined::No);
        let found = judge(&[old.clone(), pci(0x8086, 2, Confined::No)], &mut count(std::slice::from_ref(&old)));
        assert!(matches!(&found[..], [Finding::Hardware(text)] if text.contains("8086:0002")), "{found:?}");
        assert_eq!(found[0].strength(), Strength::Stop);
        for confined in [Confined::Yes, Confined::Unknown] {
            let found = judge(&[old.clone(), pci(0x8086, 2, confined)], &mut count(std::slice::from_ref(&old)));
            let [Finding::NewDevice(text)] = &found[..] else { panic!("{found:?}") };
            assert_eq!(text.contains("keeps it out"), confined == Confined::Yes, "{text}");
            assert_eq!(found[0].strength(), Strength::Notify);
        }
    }

    #[test]
    fn a_known_memory_reader_stops_chatty_even_if_it_was_there_first() {
        let board = [pci(0x10ee, 0x0666, Confined::Yes)];
        let found = judge(&board, &mut count(&board));
        assert!(matches!(&found[..], [Finding::Hardware(text)] if text.contains("PCILeech")), "{found:?}");
    }

    #[test]
    fn devices_connected_at_once_are_all_told() {
        let reader = pci(0x10ee, 0x0666, Confined::No);
        let (one, other) = (pci(0x8086, 1, Confined::No), pci(0x8086, 2, Confined::No));
        let found = judge(&[reader.clone(), reader, one.clone(), one, other, keyboard("k")], &mut Seen::new());
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(said.len(), 4, "{said:?}");
        for part in
            ["PCILeech memory-reading board is connected to this computer (2 of them)", "8086:0001 (2 of them)", "8086:0002", "keyboard"]
        {
            assert_eq!(said.iter().filter(|text| text.contains(part)).count(), 1, "{part}: {said:?}");
        }
    }

    #[test]
    fn nothing_is_looked_at_until_allowed() {
        // The only test that turns the watch on: it is one per process.
        assert!(!watching());
        assert_eq!(check(), []);
        watch(true);
        assert!(watching());
        assert_eq!(check(), []); // nothing was plugged in since
        watch(false);
        assert!(!watching());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_keyboards_and_confinement_are_recognised() {
        use imp::*;
        assert!(types_letters("402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe"));
        assert!(!types_letters("10000000000000 0")); // a power button
        assert!(!types_letters("1f0000 0 0 0 0")); // a mouse
        assert!(!types_letters(""));
        assert_eq!(confinement(Some("DMA-FQ"), true), Confined::Yes);
        assert_eq!(confinement(Some("identity"), true), Confined::No);
        assert_eq!(confinement(None, false), Confined::No);
        assert_eq!(confinement(None, true), Confined::Unknown);
    }

    #[test]
    #[cfg(windows)]
    fn windows_says_which_devices_there_are_and_how_it_is_protected() {
        use imp::*;
        let id = r"PCI\VEN_10EE&DEV_0666&SUBSYS_000710EE&REV_02\4&2A3B&0&0008";
        assert_eq!(model(id), r"PCI\VEN_10EE&DEV_0666&SUBSYS_000710EE&REV_02");
        assert_eq!(pci_numbers(id), Some((0x10ee, 0x0666)));
        assert_eq!(pci_numbers(r"PCI\VEN_10"), None);
        assert!(devices().iter().filter(|d| d.kind == Kind::Pci).all(|d| d.pci.is_some()));
        for safeguard in safeguards() {
            println!("{}: {:?}", safeguard.name, safeguard.on);
        }
        assert!(safeguards().iter().any(|s| s.on.is_some()));
    }
}
