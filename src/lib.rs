//! Chatty: end-to-end encrypted command-line messaging for a small circle of friends.
#![deny(unsafe_code)]
pub mod chats;
pub mod client;
pub mod crypto;
pub mod files;
pub mod invite;
pub mod json;
pub mod keystore;
pub mod logging;
pub mod protocol;
pub mod server;
pub mod tls;
