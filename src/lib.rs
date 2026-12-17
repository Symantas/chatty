//! Chatty: end-to-end encrypted command-line messaging for a small circle of friends.
#![deny(unsafe_code)]
#![allow(clippy::type_complexity)]
pub mod app;
pub mod chats;
pub mod cli;
pub mod client;
pub mod crypto;
pub mod files;
pub mod guard;
pub mod hardening;
pub mod hosting;
pub mod integrity;
pub mod invite;
pub mod json;
pub mod keystore;
pub mod locked;
pub mod logging;
pub mod protocol;
pub mod screen;
pub mod server;
pub mod tls;
#[cfg(windows)]
pub(crate) mod winapi;
