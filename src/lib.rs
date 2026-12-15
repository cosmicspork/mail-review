//! Mail for agents that reads and saves drafts and never sends. Reads answer
//! directly; saving a draft is a write the operator approves first. Each call
//! reaches the mail server through a backend adapter and keeps nothing
//! afterwards: no cache, no credential, no connection.
//!
//! The IMAP adapter answers the reads (`status`, `folders`, `search`, `read`,
//! `thread`) and saves drafts. The proton-local-api adapter is not written
//! yet.

pub mod adapter;
pub mod compose;
pub mod config;
pub mod contract;
pub mod imap;
pub mod mcp;
pub mod message;
#[cfg(unix)]
pub mod serve;
pub mod tools;
