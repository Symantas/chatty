// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How Windows loads the DLLs Chatty is linked with.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // From System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), never from the folder chatty.exe is in,
    // where another program of yours could put a DLL of the same name.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}
