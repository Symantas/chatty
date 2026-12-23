// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Known memory tools, by the names of their program files.

#[cfg(target_os = "linux")]
use super::linux::{self, Process};
#[cfg(windows)]
use super::windows::processes;
use super::Finding;

/// Tools made to read, change or inject into other programs' memory: (name,
/// program file names without .exe, lower case). Any of them running, anywhere
/// on this computer, locks the chat window or stops Chatty. Renaming one gets past this list, which is
/// why the watchdog also looks for what such tools do (debuggers, handles,
/// injected code); the list catches them before they act, and names them. No name that an
/// everyday program also has: "scylla" is a database, "r2" a storage tool. Nor
/// "rr", which records only programs it starts itself, or "java", which is all
/// that shows of Ghidra (its debugger runs GDB or LLDB).
pub const KNOWN_TOOLS: &[(&str, &[&str])] = &[
    ("Cheat Engine", &["cheatengine", "cheatengine-x86_64", "cheatengine-x86_64-sse4-avx2", "cheatengine-i386", "cheat engine"]),
    ("x64dbg", &["x64dbg", "x32dbg", "x96dbg"]),
    ("OllyDbg", &["ollydbg"]),
    ("WinDbg", &["windbg", "windbgx", "dbgx.shell"]),
    ("IDA", &["ida", "ida64", "idaq", "idaq64", "idat", "idat64"]),
    ("ReClass", &["reclass", "reclass.net", "reclassex", "reclassex64"]),
    ("System Informer (Process Hacker)", &["systeminformer", "processhacker"]),
    ("HxD", &["hxd", "hxd32", "hxd64"]),
    ("ArtMoney", &["artmoney"]),
    ("Extreme Injector", &["extreme injector v3", "extreme injector"]),
    ("Xenos injector", &["xenos", "xenos64"]),
    ("Scylla", &["scylla_x64", "scylla_x86"]),
    ("Frida", &["frida", "frida-server", "frida-inject"]),
    ("GDB", &["gdb", "gdbserver"]),
    ("LLDB", &["lldb", "lldb-server"]),
    ("strace", &["strace"]),
    ("ltrace", &["ltrace"]),
    ("scanmem / GameConqueror", &["scanmem", "gameconqueror"]),
    ("PINCE", &["pince"]),
    ("radare2", &["radare2"]),
    ("edb", &["edb"]),
    // Windows' own ways to copy a program's memory (Task Manager, rundll32 with comsvcs.dll) are
    // not here: those programs do everyday work, and are noticed by the handle they open.
    ("ProcDump", &["procdump", "procdump64", "procdump64a"]),
    ("Process Explorer", &["procexp", "procexp64", "procexp64a"]),
    ("Process Monitor", &["procmon", "procmon64", "procmon64a"]),
    // On other systems these are names of everyday programs too.
    #[cfg(windows)]
    ("Debugging Tools for Windows", &["cdb", "ntsd", "kd", "ntkd"]),
    ("WinPmem", &["winpmem", "winpmem_mini_x64", "winpmem_mini_x86"]),
    ("DumpIt", &["dumpit"]),
    ("Magnet RAM Capture", &["mrcv120"]),
    ("Belkasoft RAM Capturer", &["ramcapture", "ramcapture32", "ramcapture64"]),
    ("FTK Imager", &["ftk imager"]),
    ("NanoDump", &["nanodump", "nanodump.x64", "nanodump.x86"]),
    ("GDB for other processors", &["gdb-multiarch"]),
    ("gcore", &["gcore"]),
    ("Rizin", &["rizin"]),
    ("frida-trace", &["frida-trace"]),
    ("perf", &["perf"]),
    ("bpftrace", &["bpftrace"]),
    ("drgn", &["drgn"]),
    // These copy all of the computer's memory.
    ("AVML", &["avml"]),
    ("memdump", &["memdump"]),
];

/// Kernel modules that hand out all of the computer's memory: (name, module).
#[cfg(target_os = "linux")]
const KNOWN_MODULES: &[(&str, &str)] = &[("LiME", "lime"), ("fmem", "fmem")];

/// Which known tool a program file named `name` is, if any.
pub fn known_tool(name: &str) -> Option<&'static str> {
    let stem = file_stem(name);
    KNOWN_TOOLS.iter().find(|(_, files)| files.contains(&stem.as_str())).map(|(tool, _)| *tool)
}

/// More program names to treat as known tools, comma-separated (your own
/// additions to `KNOWN_TOOLS`; it can only add to the list).
pub const EXTRA_TOOLS: &str = "CHATTY_EXTRA_KNOWN_TOOLS";

fn file_stem(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_lowercase();
    base.strip_suffix(".exe").map(str::to_owned).unwrap_or(base)
}

/// Which tool a program file named `name` is, from `KNOWN_TOOLS` and `extra`.
pub(super) fn tool_named(name: &str, extra: &[String]) -> Option<String> {
    known_tool(name).map(str::to_owned).or_else(|| {
        let stem = file_stem(name);
        extra.contains(&stem).then_some(stem)
    })
}

/// The tools you added (`EXTRA_TOOLS`).
fn extra_tools() -> Vec<String> {
    std::env::var(EXTRA_TOOLS).unwrap_or_default().split(',').map(str::trim).map(file_stem).filter(|s| !s.is_empty()).collect()
}

/// Every known tool running, other than in this process.
#[cfg(target_os = "linux")]
pub(super) fn running() -> Vec<Finding> {
    let extra = extra_tools();
    let own = std::process::id();
    let programs = linux::processes().into_iter().filter(|process| process.pid != own).filter_map(|process| judge(&process, &extra));
    let modules = linux::modules();
    let modules = KNOWN_MODULES.iter().filter(|(_, module)| modules.iter().any(|loaded| loaded == module));
    programs
        .chain(modules.map(|(tool, module)| {
            Finding::ForeignAccess(format!("a kernel module that can copy all of this computer's memory is loaded: {tool} ({module})"))
        }))
        .collect()
}

/// What to say of `process`, if it is a known tool or is called like one. Any
/// program can take any name, so only two things count as proof: that it runs
/// the tool installed on this computer, or the file of one that you listed
/// yourself.
#[cfg(target_os = "linux")]
pub(super) fn judge(process: &Process, extra: &[String]) -> Option<Finding> {
    let pid = process.pid;
    if let Some(path) = &process.program {
        let file = path.trim_end_matches(" (deleted)");
        if let Some(tool) = tool_named(file, extra) {
            let proven = extra.contains(&file_stem(file)) || linux::runs_installed(pid, path);
            let what = format!("{tool} ({file}, process {pid})");
            return Some(if proven { Finding::Interference(what) } else { Finding::ToolName(what) });
        }
    }
    let name = &process.name;
    let tool = tool_named(name, extra).or_else(|| tool_cut_short(name))?;
    Some(Finding::ToolName(format!("{tool} ({name}, process {pid})")))
}

/// Which known tool has a name that Linux cuts down to `name`: it keeps 15 bytes.
#[cfg(target_os = "linux")]
pub(super) fn tool_cut_short(name: &str) -> Option<String> {
    let name = name.to_lowercase();
    let cut = |file: &&str| file.len() > 15 && file.get(..15) == Some(name.as_str());
    KNOWN_TOOLS.iter().find(|(_, files)| files.iter().any(cut)).map(|(tool, _)| (*tool).to_owned())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn processes() -> Vec<(u32, Vec<String>)> {
    Vec::new()
}

/// Every known tool running, other than in this process.
#[cfg(not(target_os = "linux"))]
pub(super) fn running() -> Vec<Finding> {
    let extra = extra_tools();
    let own = std::process::id();
    processes()
        .into_iter()
        .filter(|(pid, _)| *pid != own)
        .filter_map(|(pid, names)| names.iter().find_map(|file| Some(format!("{} ({file}, process {pid})", tool_named(file, &extra)?))))
        .map(Finding::Interference)
        .collect()
}
