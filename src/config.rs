//! Environment and accounts file, parsed once. Unknown `MMB_` variables and malformed account lines are errors.

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const BOT_LOCALPART: &str = "mailbot";
pub const GHOST_PREFIX: &str = "mail_";

const ALLOWED: [&str; 16] = [
	"MMB_HOMESERVER_URL",
	"MMB_SERVER_NAME",
	"MMB_OWNER_MXID",
	"MMB_AS_TOKEN",
	"MMB_HS_TOKEN",
	"MMB_DOUBLEPUPPET_TOKEN",
	"MMB_JMAP_URL",
	"MMB_ACCOUNTS_FILE",
	"MMB_STATE_DIR",
	"MMB_LISTEN",
	"MMB_BACKFILL",
	"MMB_POLL_SECONDS",
	"MMB_MAX_ATTACHMENT_MB",
	"MMB_HISTORY_SINCE",
	"MMB_HISTORY_LIMIT",
	"MMB_ENCRYPT",
];

/// A value that never shows up in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
	#[must_use]
	pub fn new(value: impl Into<String>) -> Self {
		Self(value.into())
	}

	#[must_use]
	pub fn expose(&self) -> &str {
		&self.0
	}
}

impl std::fmt::Debug for Secret {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("[secret]")
	}
}

#[derive(Debug, Clone, PartialEq)]
pub struct Account {
	/// Lowercased; also the JMAP login.
	pub address: String,
	pub password: Secret,
}

/// One `address password` pair per line. Blank lines and `#` comments are skipped.
pub fn parse_accounts(text: &str) -> Result<Vec<Account>> {
	let mut accounts: Vec<Account> = Vec::new();
	for (number, line) in (1..).zip(text.lines()) {
		let line = line.trim();
		if line.is_empty() || line.starts_with('#') {
			continue;
		}
		// The line itself is never echoed: it holds a password.
		let fields: Vec<&str> = line.split_whitespace().collect();
		let &[address, password] = fields.as_slice() else {
			bail!("accounts file line {number}: expected `address app-password`");
		};
		ensure!(
			crate::mail::valid_address(address),
			"accounts file line {number}: first field is not an email address"
		);
		let address = address.to_lowercase();
		ensure!(
			accounts.iter().all(|a| a.address != address),
			"accounts file line {number}: duplicate account"
		);
		accounts.push(Account {
			address,
			password: Secret::new(password),
		});
	}
	ensure!(!accounts.is_empty(), "accounts file lists no accounts");
	Ok(accounts)
}

/// Import of older mail. Absent means off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct History {
	/// Midnight UTC of the first day to import, in seconds since the epoch.
	pub since: i64,
	/// Most emails to import per account, counted over all runs.
	pub limit: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Config {
	pub homeserver: Url,
	pub server_name: String,
	pub owner: String,
	pub as_token: Secret,
	pub hs_token: Secret,
	/// as_token of a double puppet appservice. Used only to accept room invites for the owner and
	/// to mark imported history as read.
	pub doublepuppet_token: Option<Secret>,
	pub jmap: Url,
	pub accounts_file: PathBuf,
	pub state_dir: PathBuf,
	pub listen: SocketAddr,
	pub backfill: u32,
	pub poll: Duration,
	pub max_attachment: usize,
	pub history: Option<History>,
	/// New thread rooms are encrypted up to the bridge.
	pub encrypt: bool,
}

/// Strictly `YYYY-MM-DD`, not in the future.
fn day(value: &str) -> Result<i64> {
	let start = OffsetDateTime::parse(&format!("{value}T00:00:00Z"), &Rfc3339)
		.ok()
		.filter(|_| value.len() == 10)
		.context("MMB_HISTORY_SINCE must be a date written YYYY-MM-DD")?;
	ensure!(
		start <= OffsetDateTime::now_utc(),
		"MMB_HISTORY_SINCE must not be in the future"
	);
	Ok(start.unix_timestamp())
}

fn http_url(key: &str, value: &str) -> Result<Url> {
	let url = Url::parse(value).with_context(|| format!("{key} is not a URL"))?;
	ensure!(
		matches!(url.scheme(), "http" | "https") && url.path() == "/" && url.query().is_none(),
		"{key} must be http(s)://host[:port] without a path"
	);
	ensure!(
		url.username().is_empty() && url.password().is_none(),
		"{key} must not hold credentials"
	);
	Ok(url)
}

impl Config {
	pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> Result<Self> {
		let vars: HashMap<String, String> = vars.into_iter().filter(|(k, _)| k.starts_with("MMB_")).collect();
		if let Some(unknown) = vars.keys().find(|k| !ALLOWED.contains(&k.as_str())) {
			bail!("unknown setting {unknown}; allowed: {}", ALLOWED.join(", "));
		}
		let optional = |key: &str| vars.get(key).filter(|v| !v.is_empty()).map(String::as_str);
		let required = |key: &str| optional(key).with_context(|| format!("{key} is required"));
		let number = |key: &str, default: u32, min: u32, max: u32| -> Result<u32> {
			let value = match optional(key) {
				None => default,
				Some(v) => v.parse().with_context(|| format!("{key} must be a number"))?,
			};
			ensure!((min..=max).contains(&value), "{key} must be between {min} and {max}");
			Ok(value)
		};

		let server_name = required("MMB_SERVER_NAME")?.to_owned();
		let owner = required("MMB_OWNER_MXID")?.to_owned();
		let localpart = owner
			.strip_prefix('@')
			.and_then(|o| o.strip_suffix(&format!(":{server_name}")))
			.context("MMB_OWNER_MXID must be @user:MMB_SERVER_NAME")?;
		ensure!(
			!localpart.is_empty() && localpart != BOT_LOCALPART && !localpart.starts_with(GHOST_PREFIX),
			"MMB_OWNER_MXID must not be empty or inside the bridge namespace"
		);
		let (as_token, hs_token) = (required("MMB_AS_TOKEN")?, required("MMB_HS_TOKEN")?);
		ensure!(as_token != hs_token, "MMB_AS_TOKEN and MMB_HS_TOKEN must differ");
		let doublepuppet_token = optional("MMB_DOUBLEPUPPET_TOKEN")
			.map(|t| {
				t.strip_prefix("as_token:")
					.filter(|t| !t.is_empty())
					.map(Secret::new)
					.context("MMB_DOUBLEPUPPET_TOKEN must look like as_token:<token>")
			})
			.transpose()?;

		let limit = optional("MMB_HISTORY_LIMIT")
			.map(|_| number("MMB_HISTORY_LIMIT", 1, 1, 1_000_000))
			.transpose()?;
		let history = optional("MMB_HISTORY_SINCE")
			.map(|since| {
				anyhow::Ok(History {
					since: day(since)?,
					limit,
				})
			})
			.transpose()?;
		ensure!(
			history.is_some() || limit.is_none(),
			"MMB_HISTORY_LIMIT needs MMB_HISTORY_SINCE"
		);

		let encrypt = match optional("MMB_ENCRYPT") {
			None | Some("false") => false,
			Some("true") => true,
			Some(_) => bail!("MMB_ENCRYPT must be true or false"),
		};

		Ok(Self {
			homeserver: http_url("MMB_HOMESERVER_URL", required("MMB_HOMESERVER_URL")?)?,
			server_name,
			owner,
			as_token: Secret::new(as_token),
			hs_token: Secret::new(hs_token),
			doublepuppet_token,
			jmap: http_url("MMB_JMAP_URL", required("MMB_JMAP_URL")?)?,
			accounts_file: optional("MMB_ACCOUNTS_FILE").unwrap_or("/run/secrets/accounts").into(),
			state_dir: optional("MMB_STATE_DIR").unwrap_or("/state").into(),
			listen: optional("MMB_LISTEN")
				.unwrap_or("0.0.0.0:29330")
				.parse()
				.context("MMB_LISTEN must be ip:port")?,
			backfill: number("MMB_BACKFILL", 0, 0, 50)?,
			poll: Duration::from_secs(number("MMB_POLL_SECONDS", 15, 5, 3600)?.into()),
			max_attachment: usize::try_from(number("MMB_MAX_ATTACHMENT_MB", 20, 0, 90)?)? * 1024 * 1024,
			history,
			encrypt,
		})
	}

	#[must_use]
	pub fn mxid(&self, localpart: &str) -> String {
		format!("@{localpart}:{}", self.server_name)
	}

	/// True for the bot and every ghost, i.e. senders the bridge itself controls.
	#[must_use]
	pub fn is_bridge_user(&self, mxid: &str) -> bool {
		mxid.strip_suffix(&format!(":{}", self.server_name))
			.and_then(|m| m.strip_prefix('@'))
			.is_some_and(|l| l == BOT_LOCALPART || l.starts_with(GHOST_PREFIX))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn base() -> Vec<(String, String)> {
		[
			("MMB_HOMESERVER_URL", "http://hs:8008"),
			("MMB_SERVER_NAME", "droak.sh"),
			("MMB_OWNER_MXID", "@me:droak.sh"),
			("MMB_AS_TOKEN", "as-secret"),
			("MMB_HS_TOKEN", "hs-secret"),
			("MMB_JMAP_URL", "http://stalwart:8080"),
			("PATH", "/bin"),
		]
		.map(|(k, v)| (k.to_owned(), v.to_owned()))
		.to_vec()
	}

	fn with(key: &str, value: &str) -> Result<Config> {
		let mut vars = base();
		vars.retain(|(k, _)| k != key);
		vars.push((key.to_owned(), value.to_owned()));
		Config::from_vars(vars)
	}

	#[test]
	fn defaults_and_redaction() {
		let c = Config::from_vars(base()).unwrap();
		assert_eq!((c.backfill, c.poll.as_secs()), (0, 15));
		assert_eq!(c.doublepuppet_token, None);
		assert_eq!(c.history, None);
		assert!(!c.encrypt);
		assert!(with("MMB_ENCRYPT", "true").unwrap().encrypt);
		let since = with("MMB_HISTORY_SINCE", "1970-01-02").unwrap().history;
		assert_eq!(
			since,
			Some(History {
				since: 86_400,
				limit: None
			})
		);
		assert!(c.is_bridge_user("@mail_a=40b.c:droak.sh"));
		assert!(c.is_bridge_user("@mailbot:droak.sh"));
		assert!(!c.is_bridge_user("@me:droak.sh"));
		assert!(!c.is_bridge_user("@mail_x:evil.example"));
		let printed = format!("{c:?}");
		assert!(!printed.contains("as-secret") && !printed.contains("hs-secret"));
	}

	#[test]
	fn rejections() {
		for (key, value) in [
			("MMB_BACKFIL", "1"),
			("MMB_BACKFILL", "51"),
			("MMB_BACKFILL", "-1"),
			("MMB_POLL_SECONDS", "1"),
			("MMB_MAX_ATTACHMENT_MB", "500"),
			("MMB_OWNER_MXID", "@me:matrix.org"),
			("MMB_OWNER_MXID", "@mailbot:droak.sh"),
			("MMB_DOUBLEPUPPET_TOKEN", "raw"),
			("MMB_HS_TOKEN", "as-secret"),
			("MMB_HS_TOKEN", ""),
			("MMB_JMAP_URL", "imap://stalwart"),
			("MMB_JMAP_URL", "http://stalwart:8080/jmap"),
			("MMB_JMAP_URL", "http://u:p@stalwart:8080"),
			("MMB_LISTEN", "29330"),
			("MMB_HISTORY_SINCE", "2026-5-30"),
			("MMB_HISTORY_SINCE", "30-05-2026"),
			("MMB_HISTORY_SINCE", "2026-02-30"),
			("MMB_HISTORY_SINCE", "2026-05-30T00:00:00Z"),
			("MMB_HISTORY_SINCE", "9999-01-01"),
			("MMB_HISTORY_SINCE", "yesterday"),
			// A cap alone would look like an import that does nothing.
			("MMB_HISTORY_LIMIT", "50"),
			("MMB_HISTORY_SINC", "2026-05-30"),
			("MMB_ENCRYPT", "yes"),
		] {
			assert!(with(key, value).is_err(), "{key}={value}");
		}
		assert!(Config::from_vars(Vec::new()).is_err());
		for limit in ["0", "-1", "many", "1000001"] {
			let mut vars = base();
			vars.push(("MMB_HISTORY_SINCE".into(), "2026-05-30".into()));
			vars.push(("MMB_HISTORY_LIMIT".into(), limit.into()));
			assert!(Config::from_vars(vars).is_err(), "{limit}");
		}
	}

	#[test]
	fn accounts() {
		let ok = parse_accounts("# c\n\nYuta@Droak.sh  pw1\nme@droak.sh pw2\n").unwrap();
		assert_eq!(ok[0].address, "yuta@droak.sh");
		assert_eq!(ok.len(), 2);
		for bad in [
			"",
			"yuta@droak.sh",
			"yuta@droak.sh pw extra",
			"yuta pw",
			"a@b.c x\nA@b.c y",
		] {
			assert!(parse_accounts(bad).is_err(), "{bad:?}");
		}
		let error = parse_accounts("yuta@droak.sh hunter2 extra").unwrap_err();
		assert!(!format!("{error:#}").contains("hunter2"));
	}
}
