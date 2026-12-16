//! Mail for agents that reads and saves drafts and never sends. Reads answer
//! directly; saving a draft is a write the operator approves first. Each call
//! reaches the mail server through a backend adapter and keeps nothing
//! afterwards: no cache, no credential, no connection.
//!
//! Two adapters answer the reads (`status`, `folders`, `search`, `read`,
//! `thread`) and save drafts: IMAP, and proton-local-api.

pub mod adapter;
pub mod compose;
pub mod config;
pub mod contract;
pub mod imap;
pub mod mcp;
pub mod message;
pub mod node;
pub mod proton;
#[cfg(unix)]
pub mod serve;
pub mod tools;
