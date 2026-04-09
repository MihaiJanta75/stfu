//! stfu — AI-native secrets manager library.
//!
//! Your secrets deserve silence.
//!
//! This crate provides both a CLI and a library API for managing encrypted secrets.
//! Secrets are stored locally in SQLite databases, encrypted with AES-256-GCM.

pub mod commands;
pub mod utils;
pub mod vault;

pub use vault::{Vault, VaultOptions, Secret, SecretMeta, SecretHistoryEntry};
pub use vault::crypto::{encrypt, decrypt, key_to_bytes, generate_key};
pub use vault::keychain::{get_key, store_key, is_keychain_available, KeychainResult};
