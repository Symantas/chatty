//! Known memory tools, by the names of their program files.

#[cfg(target_os = "linux")]
use super::linux::processes;
#[cfg(windows)]
use super::windows::processes;

/// Tools made to read, change or inject into other programs' memory: (name,
/// program file names without .exe, lower case). Any of them running, anywhere
/// on this computer, stops Chatty. Renaming one gets past this list, which is
/// why the watchdog also looks for what such tools do (debuggers, handles,
/// injected code); the list catches them before they act, and names them. No name that an
/// everyday program also has: "scylla" is a database, "r2" a storage tool.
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
];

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

#[cfg(not(any(target_os = "linux", windows)))]
fn processes() -> Vec<(u32, Vec<String>)> {
    Vec::new()
}

/// Every known tool running, other than in this process.
pub(super) fn running() -> Vec<String> {
    let extra: Vec<String> =
        std::env::var(EXTRA_TOOLS).unwrap_or_default().split(',').map(str::trim).map(file_stem).filter(|s| !s.is_empty()).collect();
    let own = std::process::id();
    processes()
        .into_iter()
        .filter(|(pid, _)| *pid != own)
        .filter_map(|(pid, names)| names.iter().find_map(|file| Some(format!("{} ({file}, process {pid})", tool_named(file, &extra)?))))
        .collect()
}
