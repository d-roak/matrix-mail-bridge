pub mod appservice;
pub mod config;
pub mod crypto;
pub mod engine;
pub mod html;
pub mod jmap;
pub mod mail;
pub mod matrix;
pub mod state;

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the epoch.
#[must_use]
pub fn now_ms() -> i64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Lowercase hex SHA-256 of the parts, NUL separated, for stable ids.
#[must_use]
pub fn digest(parts: &[&str]) -> String {
	use sha2::{Digest, Sha256};
	let mut hash = Sha256::new();
	for part in parts {
		hash.update(part.as_bytes());
		hash.update([0]);
	}
	hash.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect()
}
