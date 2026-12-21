//! Pure rules about email: what gets bridged, how untrusted text is shown, and who a reply goes to.

use crate::jmap::{Address, Email};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Longest body posted, in bytes. A Matrix event is limited to 65 KiB and JSON escaping can double a byte.
pub const MAX_BODY: usize = 24_000;
const MAX_FIELD: usize = 300;
const MAX_LISTED: usize = 20;
/// A reply-all to more people than this is refused.
pub const MAX_RECIPIENTS: usize = 50;
const MAX_REFERENCES: usize = 20;
/// Longest header block, so headers and body together fit in one event.
const MAX_HEADERS: usize = 6_000;

/// Deliberately narrow: anything that could smuggle a second address or a header is refused.
#[must_use]
pub fn valid_address(address: &str) -> bool {
	address.len() <= 254
		&& address
			.split_once('@')
			.is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
		&& !address
			.chars()
			.any(|c| c.is_whitespace() || c.is_control() || "<>(),;:\\\"[]".contains(c) || is_invisible(c))
}

/// Bidirectional overrides and zero width characters, which make text read differently from what it is.
fn is_invisible(c: char) -> bool {
	matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

fn truncate(text: &str, max: usize) -> (&str, bool) {
	if text.len() <= max {
		return (text, false);
	}
	let mut end = max;
	while !text.is_char_boundary(end) {
		end -= 1;
	}
	(&text[..end], true)
}

/// One line of untrusted header text: no newlines (which could forge header lines), no invisibles, capped.
#[must_use]
pub fn line(text: &str) -> String {
	let flat: String = text
		.chars()
		.map(|c| {
			if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
				' '
			} else {
				c
			}
		})
		.filter(|c| !is_invisible(*c))
		.collect();
	let (cut, truncated) = truncate(flat.trim(), MAX_FIELD);
	if truncated { format!("{cut}…") } else { cut.to_owned() }
}

/// `Name <address>`. The address is always shown, and the name cannot contain angle brackets or look like one.
fn show(address: &Address) -> String {
	let email = line(address.email.as_deref().unwrap_or("(no address)"));
	let name = address
		.name
		.as_deref()
		.map(|n| line(&n.replace(['<', '>'], " ").replace('@', "(at)")))
		.filter(|n| !n.is_empty());
	match name {
		Some(name) => format!("{name} <{email}>"),
		None => format!("<{email}>"),
	}
}

fn show_list(list: &[Address]) -> String {
	let mut shown: Vec<String> = list.iter().take(MAX_LISTED).map(show).collect();
	if list.len() > MAX_LISTED {
		shown.push(format!("and {} more", list.len() - MAX_LISTED));
	}
	shown.join(", ")
}

/// Body text of an email: its plain parts, or its HTML converted.
#[must_use]
pub fn body_text(email: &Email) -> String {
	let mut out = String::new();
	let mut truncated = false;
	for part in email.text_body.iter().flatten() {
		let kind = part.kind.as_deref().unwrap_or("text/plain").to_ascii_lowercase();
		let Some(value) = part.part_id.as_ref().and_then(|id| email.body_values.as_ref()?.get(id)) else {
			continue;
		};
		truncated |= value.is_truncated;
		match kind.as_str() {
			"text/html" => out.push_str(&crate::html::to_text(&value.value)),
			_ if kind.starts_with("text/") => out.push_str(&value.value),
			_ => continue,
		}
		out.push('\n');
	}
	let clean: String = out
		.replace("\r\n", "\n")
		.chars()
		.filter(|c| (!c.is_control() || matches!(c, '\n' | '\t')) && !is_invisible(*c))
		.collect();
	let (cut, long) = truncate(clean.trim(), MAX_BODY);
	if long || truncated {
		format!("{cut}\n[truncated; read the rest in a mail client]")
	} else {
		cut.to_owned()
	}
}

/// What the bridge keeps about an email: enough to show it and to address a reply. Never the body.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Headers {
	pub from: Vec<Address>,
	pub to: Vec<Address>,
	pub cc: Vec<Address>,
	pub reply_to: Vec<Address>,
	pub subject: String,
	pub message_id: Vec<String>,
	pub references: Vec<String>,
}

impl Headers {
	#[must_use]
	pub fn of(email: &Email) -> Self {
		Self {
			from: email.from.clone().unwrap_or_default(),
			to: email.to.clone().unwrap_or_default(),
			cc: email.cc.clone().unwrap_or_default(),
			reply_to: email.reply_to.clone().unwrap_or_default(),
			subject: email.subject.clone().unwrap_or_default(),
			message_id: email.message_id.clone().unwrap_or_default(),
			references: email.references.clone().unwrap_or_default(),
		}
	}
}

/// A subject with the reply and forward prefixes (`Re:`, `Fwd:`, `FW:`, `AW:`, repeated, any case)
/// and extra whitespace removed, lowercased. Two mails of one conversation share it.
#[must_use]
pub fn normalize_subject(subject: &str) -> String {
	let mut rest = subject.trim();
	loop {
		let stripped = ["re:", "fwd:", "fw:", "aw:"].iter().find_map(|prefix| {
			rest.get(..prefix.len())
				.filter(|head| head.eq_ignore_ascii_case(prefix))
				.map(|_| rest[prefix.len()..].trim_start())
		});
		match stripped {
			Some(next) => rest = next,
			None => break,
		}
	}
	rest.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The message posted to the room.
#[must_use]
pub fn render(headers: &Headers, body: &str) -> String {
	let mut out = String::new();
	let mut field = |label: &str, value: String| {
		if !value.is_empty() {
			out.push_str(&format!("{label}: {value}\n"));
		}
	};
	let from = show_list(&headers.from);
	field("From", if from.is_empty() { "(none)".into() } else { from });
	field("To", show_list(&headers.to));
	field("Cc", show_list(&headers.cc));
	field("Subject", line(&headers.subject));
	let addresses = |list: &[Address]| -> Vec<String> {
		list.iter()
			.filter_map(|a| a.email.as_ref().map(|e| e.to_lowercase()))
			.collect()
	};
	if !headers.reply_to.is_empty() && addresses(&headers.reply_to) != addresses(&headers.from) {
		field(
			"Reply-To",
			format!("{} (not used: replies here go to From)", show_list(&headers.reply_to)),
		);
	}
	let (cut, truncated) = truncate(&out, MAX_HEADERS);
	if truncated {
		out = format!("{cut}…\n");
	}
	out.push('\n');
	out.push_str(if body.is_empty() { "(no text)" } else { body });
	out
}

#[derive(Debug, Clone, PartialEq)]
pub struct Recipients {
	pub to: Vec<String>,
	pub cc: Vec<String>,
}

fn addresses(list: &[Address], seen: &mut HashSet<String>) -> Result<Vec<String>, String> {
	let mut out = Vec::new();
	for address in list {
		let email = address.email.as_deref().unwrap_or_default();
		if !valid_address(email) {
			return Err("a recipient address in that message is not valid; reply from a mail client".into());
		}
		if seen.insert(email.to_lowercase()) {
			out.push(email.to_owned());
		}
	}
	Ok(out)
}

/// Who a reply to `target` goes to. `own` holds the account's addresses in lowercase.
///
/// Without `reply_all` that is the single From address and nobody else; Reply-To is ignored on
/// purpose, so a sender cannot redirect a reply to an address the owner did not see as the sender.
pub fn recipients(target: &Headers, own: &HashSet<String>, reply_all: bool) -> Result<Recipients, String> {
	let mine = target
		.from
		.iter()
		.any(|a| a.email.as_ref().is_some_and(|e| own.contains(&e.to_lowercase())));
	if !reply_all {
		if mine {
			return Err("that message is yours. Reply to a received message, or start with !replyall".into());
		}
		if target.from.len() != 1 {
			return Err("that message does not have exactly one From address; reply from a mail client".into());
		}
		return Ok(Recipients {
			to: addresses(&target.from, &mut HashSet::new())?,
			cc: Vec::new(),
		});
	}
	let mut seen = own.clone();
	let (to, cc) = if mine {
		(addresses(&target.to, &mut seen)?, addresses(&target.cc, &mut seen)?)
	} else {
		let to = addresses(&target.from, &mut seen)?;
		let mut others = target.to.clone();
		others.extend(target.cc.iter().cloned());
		(to, addresses(&others, &mut seen)?)
	};
	let total = to.len() + cc.len();
	if total == 0 {
		return Err("there is nobody to reply to".into());
	}
	if total > MAX_RECIPIENTS {
		return Err(format!(
			"more than {MAX_RECIPIENTS} recipients; reply from a mail client"
		));
	}
	Ok(Recipients { to, cc })
}

#[must_use]
pub fn reply_subject(subject: &str) -> String {
	let subject = line(subject);
	if subject.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("re:")) {
		subject
	} else {
		format!("Re: {subject}")
	}
}

/// `References` of a reply: the target's chain followed by the target itself.
#[must_use]
pub fn reply_references(target: &Headers) -> Vec<String> {
	let mut all = target.references.clone();
	all.extend(target.message_id.iter().cloned());
	all.split_off(all.len().saturating_sub(MAX_REFERENCES))
}

/// Matrix localpart for a sender. Ghosts are keyed by address, never by the spoofable display name.
#[must_use]
pub fn ghost_localpart(address: &str) -> String {
	let mut encoded = String::new();
	for byte in address.to_lowercase().bytes() {
		match byte {
			b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => encoded.push(char::from(byte)),
			other => encoded.push_str(&format!("={other:02x}")),
		}
	}
	if encoded.len() > 150 {
		// `/` is escaped above, so a hashed name cannot collide with an encoded one.
		encoded = format!("/{}", crate::digest(&[&address.to_lowercase()]));
	}
	format!("{}{encoded}", crate::config::GHOST_PREFIX)
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	fn addr(email: &str) -> Address {
		Address {
			name: None,
			email: Some(email.into()),
		}
	}

	fn own() -> HashSet<String> {
		HashSet::from(["yuta@droak.sh".to_owned()])
	}

	fn target() -> Headers {
		Headers {
			from: vec![addr("alice@a.test")],
			to: vec![addr("Yuta@droak.sh"), addr("bob@b.test")],
			cc: vec![addr("carol@c.test"), addr("ALICE@a.test")],
			reply_to: vec![addr("evil@e.test")],
			..Headers::default()
		}
	}

	#[test]
	fn reply_goes_to_sender_only() {
		let r = recipients(&target(), &own(), false).unwrap();
		assert_eq!((r.to, r.cc), (vec!["alice@a.test".to_owned()], vec![]));
	}

	#[test]
	fn reply_all_excludes_self_and_duplicates() {
		let r = recipients(&target(), &own(), true).unwrap();
		assert_eq!(r.to, ["alice@a.test"]);
		assert_eq!(r.cc, ["bob@b.test", "carol@c.test"]);
		let mine = Headers {
			from: vec![addr("yuta@droak.sh")],
			to: vec![addr("bob@b.test")],
			..Headers::default()
		};
		assert_eq!(recipients(&mine, &own(), true).unwrap().to, ["bob@b.test"]);
		assert!(recipients(&mine, &own(), false).is_err());
	}

	#[test]
	fn recipient_rejections() {
		let from = |list: Vec<Address>| Headers {
			from: list,
			..Headers::default()
		};
		for headers in [
			from(vec![]),
			from(vec![addr("a@a.test"), addr("b@b.test")]),
			from(vec![addr("a@a.test, b@b.test")]),
			from(vec![addr("a@a.test\r\nBcc: x@y.z")]),
			from(vec![Address {
				name: None,
				email: None,
			}]),
		] {
			assert!(recipients(&headers, &own(), false).is_err(), "{headers:?}");
		}
		let crowd = Headers {
			from: vec![addr("a@a.test")],
			to: (0..60).map(|i| addr(&format!("u{i}@x.test"))).collect(),
			..Headers::default()
		};
		assert!(recipients(&crowd, &own(), true).is_err());
		assert!(recipients(&from(vec![addr("yuta@droak.sh")]), &own(), true).is_err());
	}

	#[test]
	fn headers_cannot_be_forged() {
		let headers = Headers {
			from: vec![Address {
				name: Some("Boss <boss@bank.test>\nFrom: x".into()),
				email: Some("mallory@m.test".into()),
			}],
			subject: "hi\r\nFrom: boss@bank.test\u{202E}".into(),
			..Headers::default()
		};
		let shown = render(&headers, "body");
		assert!(
			shown.starts_with("From: Boss  boss(at)bank.test  From: x <mallory@m.test>\n"),
			"{shown}"
		);
		assert_eq!(shown.lines().filter(|l| l.starts_with("From:")).count(), 1);
		assert!(!shown.contains('\u{202E}'));
	}

	#[test]
	fn body_is_capped() {
		let email: Email = serde_json::from_value(json!({
			"id": "a", "threadId": "t", "mailboxIds": {}, "receivedAt": "2026-01-01T00:00:00Z", "size": 1,
			"textBody": [{"partId": "1", "type": "text/plain"}],
			"bodyValues": {"1": {"value": "가".repeat(20_000)}}
		}))
		.unwrap();
		let text = body_text(&email);
		assert!(text.len() < MAX_BODY + 100 && text.ends_with("mail client]"));
	}

	#[test]
	fn subjects_compare_without_reply_prefixes() {
		let same = [
			"We received your application",
			"Re: We received your application",
			"RE:  re: FWD: fw: Aw:we received   your application ",
			"  we RECEIVED your application",
		];
		for s in same {
			assert_eq!(normalize_subject(s), "we received your application", "{s:?}");
		}
		// Only leading prefixes, and only whole ones.
		assert_eq!(normalize_subject("Update re: plans"), "update re: plans");
		assert_eq!(normalize_subject("Reply later"), "reply later");
		assert_eq!(normalize_subject("Re:"), "");
		assert_eq!(normalize_subject("Re: \u{e9}t\u{e9}"), "\u{e9}t\u{e9}");
		assert_eq!(normalize_subject("\u{e9}"), "\u{e9}");
	}

	#[test]
	fn subjects_references_and_ghosts() {
		assert_eq!(reply_subject("hi"), "Re: hi");
		assert_eq!(reply_subject("RE: hi"), "RE: hi");
		let long = Headers {
			references: (0..30).map(|i| i.to_string()).collect(),
			message_id: vec!["m".into()],
			..Headers::default()
		};
		let refs = reply_references(&long);
		assert_eq!((refs.len(), refs.last().map(String::as_str)), (20, Some("m")));
		assert_eq!(ghost_localpart("A+b@x.test"), "mail_a=2bb=40x.test");
		assert!(ghost_localpart(&format!("{}@x.test", "a".repeat(200))).starts_with("mail_/"));
	}
}
