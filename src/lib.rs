// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty: end-to-end encrypted command-line messaging for a small circle of friends.
//!
//! `unsafe` code is denied (see `[lints]` in Cargo.toml) except in the few modules
//! that talk to the system (`alloc`, `locked`, `hardening`, `hardware` and others),
//! where every block says why it is sound.
#![deny(unsafe_code)]
#![allow(clippy::type_complexity)]
pub mod alloc;
pub mod app;
pub mod bridges;
pub mod chats;
pub mod clean;
pub mod cli;
pub mod client;
pub mod clipboard;
pub mod console;
pub mod crypto;
pub mod download;
pub mod files;
pub mod group_check;
pub mod guard;
pub mod hardening;
pub mod hardware;
pub mod install;
pub mod integrity;
pub mod invite;
pub mod json;
pub mod keystore;
pub mod layers;
pub mod lockdown;
pub mod locked;
pub mod logging;
pub mod look;
pub mod mesh;
pub mod motion;
pub mod parts;
pub mod profiles;
pub mod protocol;
pub mod rings;
pub mod sandbox;
pub mod screen;
pub mod seal;
#[cfg(target_os = "linux")]
pub mod sealed;
#[cfg(target_os = "linux")]
pub mod secret_service;
pub mod server;
pub mod starter;
pub mod surface;
pub mod tls;
pub mod tor;
pub mod tor_auth;
pub mod tor_bundle;
pub mod triggers;
pub mod ui;
pub mod vault;
pub mod welcome;
#[cfg(windows)]
pub(crate) mod winapi;
pub mod window;
pub mod wipe;
pub mod words;

/// Every program built with this library (the `chatty` binary and the test
/// programs) wipes the memory it frees: see `alloc`.
#[global_allocator]
static ALLOCATOR: alloc::ZeroizingAlloc = alloc::ZeroizingAlloc(std::alloc::System);
