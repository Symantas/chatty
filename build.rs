// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How and when Windows loads the DLLs Chatty is linked with.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // From System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), never from the folder chatty.exe is in,
    // where another program of yours could put a DLL of the same name.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        // The DLLs of windows and the desktop only once something calls them. Chatty's workers (sandbox/windows.rs)
        // give up that part of Windows, and user32.dll can't load without it. (The others here load it, too. All
        // are among those that Windows itself has open for every program, so no folder is searched for them.)
        for dll in ["user32.dll", "gdi32.dll", "shell32.dll", "ole32.dll", "combase.dll"] {
            println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
        }
        println!("cargo:rustc-link-arg=delayimp.lib");
    }
}
