//! Mail for agents that reads and saves drafts and never sends. Reads answer
//! directly; saving a draft is a write the operator approves first. Each call
//! reaches the mail server through a backend adapter (IMAP, or a
//! proton-local-api HTTP service) and keeps nothing afterwards: no cache, no
//! credential, no connection.
//!
//! This is the scaffold: the Tracon plugin contract, the tools as declared,
//! and the account configuration. The adapters are not written yet, so every
//! tool but `status` answers that it is not implemented.

pub mod config;
pub mod contract;
pub mod mcp;
#[cfg(unix)]
pub mod serve;
