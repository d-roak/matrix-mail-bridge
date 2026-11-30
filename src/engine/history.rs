//! Import of older mail. It only reads the mailbox and posts to Matrix; nothing here can send mail.
//!
//! The plan (which emails, in which order) is saved first, then worked off a few emails per tick.
//! Threads are chosen whole, so raising the limit later never puts older mail below newer mail of
//! the same thread.

use super::{Engine, Linked, Post, Schedule, Verdict, fingerprint, permanent, unix, utc_date};
use crate::{
	config::{Account, History},
	jmap::{Email, JmapError, Mailboxes, PAGE},
	state::Pending,
};
use anyhow::Result;
use std::{
	collections::{BTreeMap, HashSet},
	time::Instant,
};

/// Mail younger than this, counted back from the last complete sync, is left to live bridging.
const LIVE_MARGIN: i64 = 600;
/// Tries after which an email the mail server keeps failing on gets a placeholder.
const MAX_ATTEMPTS: i64 = 5;
/// Progress is logged every this many emails.
const LOG_EVERY: i64 = 50;

/// How an email found by the history scan is shown, or `Skip`.
fn verdict(email: &Email, boxes: &Mailboxes, own: &HashSet<String>) -> Verdict {
	let in_box = |id: &str| email.mailbox_ids.get(id).copied().unwrap_or(false);
	let flagged = |k: &str| email.keywords.as_ref().is_some_and(|all| all.contains_key(k));
	let mine = || {
		let from = email.from.iter().flatten();
		from.filter_map(|a| a.email.as_ref())
			.any(|e| own.contains(&e.to_lowercase()))
	};
	let sent = boxes.sent.as_deref().is_some_and(in_box);
	let archived = boxes.archive.iter().any(|id| in_box(id));
	if boxes.excluded.iter().any(|id| in_box(id)) || flagged("$draft") || flagged("$junk") {
		Verdict::Skip
	} else if in_box(&boxes.inbox) {
		Verdict::Received
	} else if sent || (archived && mine()) {
		Verdict::Sent
	} else if archived {
		Verdict::Received
	} else {
		Verdict::Skip
	}
}

/// An eligible email found by the scan.
#[derive(Debug)]
struct Found {
	item: Pending,
	received: bool,
	/// Not yet in Matrix, and not a second copy of another found email.
	new: bool,
}

/// Picks whole threads, the one with the newest mail first, as long as they fit in `room`. A thread
/// that does not fit is passed over, so one long thread cannot hold back the rest. Threads without
/// received mail are never picked.
fn choose(found: Vec<Found>, listed: &HashSet<String>, mut room: usize) -> Vec<Pending> {
	let mut threads: BTreeMap<String, Vec<Found>> = BTreeMap::new();
	for email in found {
		threads.entry(email.item.thread_id.clone()).or_default().push(email);
	}
	let mut threads: Vec<Vec<Found>> = threads.into_values().filter(|t| t.iter().any(|e| e.received)).collect();
	threads.sort_by_key(|t| std::cmp::Reverse(t.iter().map(|e| e.item.received_at).max()));
	let mut chosen = Vec::new();
	for thread in threads {
		let new: Vec<Pending> = thread
			.into_iter()
			.filter(|e| e.new && !listed.contains(&e.item.email_id))
			.map(|e| e.item)
			.collect();
		if new.len() <= room {
			room -= new.len();
			chosen.extend(new);
		}
	}
	chosen
}

impl Engine {
	/// One slice of history import for the accounts whose live sync has nothing waiting.
	pub(super) async fn import(&mut self) {
		let Some(history) = self.config.history else {
			return;
		};
		let started = Instant::now();
		for account in self.accounts.clone() {
			let address = account.address.as_str();
			if !self.schedule.get(address).is_some_and(|s| s.caught_up)
				|| self.history.get(address).is_some_and(Schedule::waiting)
			{
				continue;
			}
			let result = self.import_account(&account, history, started).await;
			let poll = self.poll;
			let schedule = self.history.entry(account.address.clone()).or_default();
			match result {
				Ok(()) => schedule.failures = 0,
				Err(e) => {
					tracing::error!(account = address, error = %format!("{e:#}"), "history import failed; will retry");
					let mut wait = schedule.failed(poll);
					if matches!(e.downcast_ref(), Some(JmapError::Auth)) {
						wait = super::AUTH_RETRY;
					}
					schedule.due = Some(Instant::now() + wait);
				}
			}
			if started.elapsed() >= self.history_slice {
				break;
			}
		}
	}

	async fn import_account(&mut self, account: &Account, history: History, started: Instant) -> Result<()> {
		let address = account.address.as_str();
		let linked = self.link(account).await?;
		let boxes = linked.session.mailboxes().await?;
		let key = format!(
			"{}:{}",
			history.since,
			history.limit.map_or_else(|| "all".into(), |l| l.to_string())
		);
		// Scanned again only when the settings change.
		if self.state.meta(&format!("history:{address}"))?.as_deref() != Some(&key) {
			return self.plan(address, &linked, &boxes, history, &key).await;
		}
		while let Some(item) = self.state.next_history(address)? {
			self.import_one(address, &linked, &boxes, &item).await?;
			// Right away, so rooms reach the owner in the order they were filled.
			if self
				.state
				.earlier_history(address, &item.thread_id, i64::MAX)?
				.is_none() && let Some(room) = self.state.room(address, &item.thread_id)?
				&& self.state.is_uninvited(&room)?
			{
				self.welcome(&room).await?;
			}
			let (done, waiting) = self.state.history_counts(address)?;
			if waiting == 0 || (done > 0 && done % LOG_EVERY == 0) {
				tracing::info!(account = address, imported = done, waiting, "history progress");
			}
			if started.elapsed() >= self.history_slice {
				break;
			}
		}
		Ok(())
	}

	/// Lists the eligible mail since the start date and saves what to import.
	// ponytail: one pass in one tick, about two requests per 100 emails; page it across ticks if a
	// mailbox gets big enough to delay replies.
	async fn plan(&self, address: &str, linked: &Linked, boxes: &Mailboxes, history: History, key: &str) -> Result<()> {
		let Some(synced) = self.state.meta_int(&format!("synced:{address}"))? else {
			return Ok(());
		};
		let (after, before) = (utc_date(history.since)?, utc_date(synced - LIVE_MARGIN)?);
		if boxes.archive.is_empty() {
			tracing::warn!(
				account = address,
				"no Archive folder found; importing from Inbox and Sent only"
			);
		}
		let mut ids = Vec::new();
		let mut listed = HashSet::new();
		let sources = std::iter::once(&boxes.inbox).chain(&boxes.sent).chain(&boxes.archive);
		for mailbox in sources {
			let mut position = 0;
			loop {
				let page = linked.session.query_window(mailbox, &after, &before, position).await?;
				if page.is_empty() {
					break;
				}
				position += page.len();
				ids.extend(page.into_iter().filter(|id| listed.insert(id.clone())));
			}
		}
		let mut found = Vec::new();
		let mut copies = HashSet::new();
		let mut unreadable = 0;
		for page in ids.chunks(PAGE as usize) {
			let (emails, bad) = linked.session.history_metadata(page).await?;
			unreadable += bad;
			for email in emails {
				let verdict = verdict(&email, boxes, &linked.own);
				if verdict == Verdict::Skip {
					continue;
				}
				let Ok(received_at) = unix(&email.received_at) else {
					unreadable += 1;
					continue;
				};
				let mut new = !self.state.seen(address, &email.id)?;
				if new && let Some(f) = fingerprint(&email) {
					new = !self.state.seen_fingerprint(address, &f)? && copies.insert(f);
				}
				found.push(Found {
					received: verdict == Verdict::Received,
					new,
					item: Pending {
						email_id: email.id,
						thread_id: email.thread_id,
						received_at,
						attempts: 0,
					},
				});
			}
		}
		let eligible = found.len();
		let added = self.state.replan(address, key, |counted, listed| {
			let room = history
				.limit
				.map_or(usize::MAX, |limit| (limit as usize).saturating_sub(counted));
			choose(found, listed, room)
		})?;
		let (done, waiting) = self.state.history_counts(address)?;
		tracing::info!(
			account = address,
			eligible,
			added,
			imported = done,
			waiting,
			unreadable,
			"history planned"
		);
		Ok(())
	}

	/// Imports the waiting emails of a thread that are older than a live email about to be posted.
	/// A failure is logged and the live email goes ahead: new mail is never held back by history.
	pub(super) async fn import_earlier(
		&mut self,
		account: &str,
		linked: &Linked,
		boxes: &Mailboxes,
		live: &Email,
		received: i64,
	) -> Result<()> {
		if self.config.history.is_none() {
			return Ok(());
		}
		while let Some(item) = self.state.earlier_history(account, &live.thread_id, received)? {
			if let Err(e) = self.import_one(account, linked, boxes, &item).await {
				tracing::error!(account, error = %format!("{e:#}"), "cannot import older mail before new mail");
				break;
			}
		}
		Ok(())
	}

	/// Imports one planned email. On success it has left the waiting list.
	async fn import_one(&mut self, account: &str, linked: &Linked, boxes: &Mailboxes, item: &Pending) -> Result<()> {
		let result = self.post_history(account, linked, boxes, item).await;
		if result.is_err() {
			self.state.defer_history(account, &item.thread_id)?;
		}
		result
	}

	async fn post_history(&mut self, account: &str, linked: &Linked, boxes: &Mailboxes, item: &Pending) -> Result<()> {
		let id = std::slice::from_ref(&item.email_id);
		let (emails, unreadable) = linked.session.history_metadata(id).await?;
		if unreadable > 0 {
			tracing::error!(account, email = %item.email_id, "cannot read email; not imported");
		}
		// Looked at again: it may have been deleted or junked since the scan.
		let Some(meta) = emails.into_iter().next() else {
			return self.state.drop_history(account, &item.email_id);
		};
		let verdict = verdict(&meta, boxes, &linked.own);
		let fingerprint = fingerprint(&meta);
		let copy = match &fingerprint {
			Some(f) => self.state.seen_fingerprint(account, f)?,
			None => false,
		};
		if verdict == Verdict::Skip || copy || self.state.seen(account, &meta.id)? {
			return self.state.drop_history(account, &item.email_id);
		}
		// In a room the owner is already in, imported mail is marked read unless new mail waits there.
		let mark = match self.state.room(account, &meta.thread_id)? {
			Some(room)
				if self.config.doublepuppet_token.is_some() && self.state.is_joined(&room, &self.config.owner)? =>
			{
				self.matrix.has_unread(&room).await.map(|unread| !unread)?
			}
			_ => false,
		};
		let received = item.received_at;
		let posted = self
			.mirror(account, linked, &meta, verdict, received, Post::History)
			.await;
		if let Err(e) = posted {
			let stuck = item.attempts + 1 >= MAX_ATTEMPTS && matches!(e.downcast_ref(), Some(JmapError::Failed(_)));
			if !permanent(&e) && !stuck {
				return Err(e);
			}
			tracing::error!(account, email = %meta.id, error = %format!("{e:#}"), "cannot import email");
			self.placeholder(account, &meta, received, Post::History).await?;
		}
		if mark
			&& let Some(room) = self.state.room(account, &meta.thread_id)?
			&& let Some(event) = self.state.last_event(&room)?
		{
			self.mark_read(&room, &event).await?;
		}
		// Not recorded means it disappeared while being read.
		self.state.drop_history(account, &item.email_id)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn eligibility() {
		let boxes = Mailboxes {
			inbox: "in".into(),
			sent: Some("sent".into()),
			drafts: Some("dr".into()),
			excluded: vec!["junk".into(), "trash".into(), "dr".into()],
			archive: vec!["arch".into()],
		};
		let own = HashSet::from(["me@x.test".to_owned()]);
		let v = |m: &[&str], k: &[&str], from: &str| {
			let set = |all: &[&str]| {
				all.iter()
					.map(|k| ((*k).to_owned(), json!(true)))
					.collect::<serde_json::Map<_, _>>()
			};
			let email = serde_json::from_value(json!({
				"id": "a", "threadId": "t", "receivedAt": "2026-01-01T00:00:00Z", "size": 1,
				"mailboxIds": set(m), "keywords": set(k), "from": [{ "email": from }],
			}))
			.unwrap();
			verdict(&email, &boxes, &own)
		};
		assert_eq!(v(&["in"], &[], "a@y.test"), Verdict::Received);
		assert_eq!(v(&["arch"], &[], "a@y.test"), Verdict::Received);
		assert_eq!(v(&["in", "sent"], &[], "me@x.test"), Verdict::Received);
		assert_eq!(v(&["sent"], &[], "old@y.test"), Verdict::Sent);
		assert_eq!(v(&["arch", "sent"], &[], "old@y.test"), Verdict::Sent);
		assert_eq!(v(&["arch"], &[], "ME@x.test"), Verdict::Sent);
		for (m, k) in [
			(&["junk"][..], &[][..]),
			(&["trash"], &[]),
			(&["dr"], &[]),
			(&["in", "trash"], &[]),
			(&["arch", "junk"], &[]),
			(&["sent", "dr"], &[]),
			(&["arch"], &["$draft"]),
			(&["in"], &["$junk"]),
			(&["other"], &[]),
		] {
			assert_eq!(v(m, k, "a@y.test"), Verdict::Skip, "{m:?} {k:?}");
		}
	}

	fn found(id: &str, thread: &str, at: i64, received: bool, new: bool) -> Found {
		Found {
			item: Pending {
				email_id: id.into(),
				thread_id: thread.into(),
				received_at: at,
				attempts: 0,
			},
			received,
			new,
		}
	}

	#[test]
	fn whole_threads_newest_first() {
		let all = || {
			vec![
				found("old1", "old", 1, true, true),
				found("long1", "long", 2, true, true),
				found("long2", "long", 3, true, true),
				found("long3", "long", 20, true, true),
				found("new1", "new", 4, false, true),
				found("new2", "new", 10, true, true),
				// Only sent mail.
				found("sent1", "sent", 30, false, true),
				// The received mail is already bridged; the older sent one is not.
				found("half1", "half", 5, false, true),
				found("half2", "half", 6, true, false),
			]
		};
		let ids = |room, listed: &[&str]| {
			let listed = listed.iter().map(|s| (*s).to_owned()).collect();
			let mut ids: Vec<String> = choose(all(), &listed, room).into_iter().map(|p| p.email_id).collect();
			ids.sort();
			ids
		};
		assert_eq!(ids(0, &[]), [""; 0]);
		// "long" is newest but does not fit; it is passed over, never split.
		assert_eq!(ids(2, &[]), ["new1", "new2"]);
		assert_eq!(ids(3, &[]), ["long1", "long2", "long3"]);
		assert_eq!(
			ids(usize::MAX, &["old1"]),
			["half1", "long1", "long2", "long3", "new1", "new2"]
		);
	}
}
