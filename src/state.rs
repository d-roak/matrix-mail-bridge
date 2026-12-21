//! The bridge's own database. Dedupe lives in UNIQUE constraints, not in application code.
//! Message bodies are not stored, except the owner's reply while it waits to be sent.

use crate::{
	appservice::Intake,
	mail::{Headers, normalize_subject},
};
use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::HashSet, path::Path, sync::Mutex, sync::MutexGuard, sync::PoisonError};

/// How long after its last received mail a room can still take mail without threading headers.
pub const JOIN_WINDOW_SECS: i64 = 30 * 24 * 3600;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS rooms (
	account TEXT NOT NULL,
	thread_id TEXT NOT NULL,
	room_id TEXT NOT NULL,
	PRIMARY KEY (account, thread_id)
) STRICT;
CREATE INDEX IF NOT EXISTS rooms_by_id ON rooms (room_id);
CREATE TABLE IF NOT EXISTS ghosts (mxid TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS joined (room_id TEXT NOT NULL, mxid TEXT NOT NULL, PRIMARY KEY (room_id, mxid)) STRICT;
CREATE TABLE IF NOT EXISTS emails (
	account TEXT NOT NULL,
	email_id TEXT NOT NULL,
	room_id TEXT NOT NULL,
	fingerprint TEXT,
	received_at INTEGER NOT NULL,
	outgoing INTEGER NOT NULL CHECK (outgoing IN (0, 1)),
	posted_ms INTEGER NOT NULL,
	headers TEXT NOT NULL,
	PRIMARY KEY (account, email_id),
	UNIQUE (account, fingerprint)
) STRICT;
CREATE INDEX IF NOT EXISTS emails_by_room ON emails (room_id, received_at);
CREATE TABLE IF NOT EXISTS events (
	event_id TEXT PRIMARY KEY,
	account TEXT NOT NULL,
	email_id TEXT NOT NULL,
	FOREIGN KEY (account, email_id) REFERENCES emails (account, email_id)
) STRICT;
CREATE TABLE IF NOT EXISTS outbox (
	event_id TEXT PRIMARY KEY,
	room_id TEXT NOT NULL,
	account TEXT NOT NULL,
	target TEXT,
	reply_all INTEGER NOT NULL CHECK (reply_all IN (0, 1)),
	body TEXT NOT NULL,
	ts_ms INTEGER NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('queued', 'dispatched', 'sent', 'failed', 'unknown')),
	notice TEXT,
	CHECK (state <> 'queued' OR target IS NOT NULL)
) STRICT;
-- Rooms already listed in the space.
CREATE TABLE IF NOT EXISTS spaced (room_id TEXT PRIMARY KEY) STRICT;
-- Rooms made by history import that the owner is not invited to until their history is in.
CREATE TABLE IF NOT EXISTS uninvited (room_id TEXT PRIMARY KEY) STRICT;
-- Rooms with encryption on. Never removed: a room cannot go back.
CREATE TABLE IF NOT EXISTS encrypted (room_id TEXT PRIMARY KEY) STRICT;
-- Encrypted events from the owner that wait to be decrypted.
CREATE TABLE IF NOT EXISTS sealed (
	event_id TEXT PRIMARY KEY,
	room_id TEXT NOT NULL,
	account TEXT NOT NULL,
	ts_ms INTEGER NOT NULL,
	event TEXT NOT NULL
) STRICT;
-- Emails chosen for history import. `done` rows count against the limit.
CREATE TABLE IF NOT EXISTS history (
	account TEXT NOT NULL,
	email_id TEXT NOT NULL,
	thread_id TEXT NOT NULL,
	received_at INTEGER NOT NULL,
	done INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0, 1)),
	attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	PRIMARY KEY (account, email_id)
) STRICT;
CREATE INDEX IF NOT EXISTS history_by_thread ON history (account, thread_id);
";

/// Pending replies beyond this are refused.
const MAX_QUEUED: i64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendState {
	Queued,
	Dispatched,
	Sent,
	Failed,
	Unknown,
}

impl SendState {
	fn as_str(self) -> &'static str {
		match self {
			Self::Queued => "queued",
			Self::Dispatched => "dispatched",
			Self::Sent => "sent",
			Self::Failed => "failed",
			Self::Unknown => "unknown",
		}
	}

	fn parse(s: &str) -> Result<Self> {
		Ok(match s {
			"queued" => Self::Queued,
			"dispatched" => Self::Dispatched,
			"sent" => Self::Sent,
			"failed" => Self::Failed,
			"unknown" => Self::Unknown,
			other => bail!("unknown outbox state {other}"),
		})
	}
}

#[derive(Debug, Clone)]
pub struct Outgoing {
	pub event_id: String,
	pub room_id: String,
	pub account: String,
	/// Email being replied to, fixed when the owner's event arrived.
	pub target: String,
	pub reply_all: bool,
	pub body: String,
	pub ts_ms: i64,
}

/// An email waiting to be imported.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
	pub email_id: String,
	pub thread_id: String,
	pub received_at: i64,
	/// Failed tries of its thread.
	pub attempts: i64,
}

/// An encrypted event from the owner.
#[derive(Debug, Clone)]
pub struct SealedEvent {
	pub event_id: String,
	pub room_id: String,
	pub account: String,
	pub ts_ms: i64,
	/// The event as the homeserver sent it.
	pub event: String,
}

/// Mail that arrived in a JMAP thread no room exists for yet.
#[derive(Debug, Clone)]
pub struct Arrival<'a> {
	pub account: &'a str,
	pub thread_id: &'a str,
	/// Address of the sender, who is not the owner.
	pub sender: &'a str,
	pub subject: &'a str,
	pub received_at: i64,
	/// Neither In-Reply-To nor References: the mail server could not thread it.
	pub headerless: bool,
}

/// A bridged email and the Matrix events that show it.
#[derive(Debug, Clone)]
pub struct Record<'a> {
	pub account: &'a str,
	pub email_id: &'a str,
	pub room_id: &'a str,
	pub fingerprint: Option<&'a str>,
	pub received_at: i64,
	pub outgoing: bool,
	pub posted_ms: i64,
	pub headers: &'a Headers,
	pub events: &'a [String],
}

fn insert(conn: &Connection, r: &Record<'_>) -> Result<()> {
	conn.execute(
		"INSERT INTO emails VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
		params![
			r.account,
			r.email_id,
			r.room_id,
			r.fingerprint,
			r.received_at,
			r.outgoing,
			r.posted_ms,
			serde_json::to_string(r.headers)?
		],
	)?;
	for event in r.events {
		conn.execute("INSERT INTO events VALUES (?1, ?2, ?3)", [event, r.account, r.email_id])?;
	}
	// In the same transaction, so a crash cannot leave an imported email waiting or uncounted.
	conn.execute(
		"UPDATE history SET done = 1 WHERE account = ?1 AND email_id = ?2",
		[r.account, r.email_id],
	)?;
	Ok(())
}

#[derive(Debug)]
pub struct State {
	conn: Mutex<Connection>,
}

impl State {
	pub fn open(path: &Path) -> Result<Self> {
		let conn = Connection::open(path)?;
		conn.execute_batch(SCHEMA)?;
		Ok(Self { conn: Mutex::new(conn) })
	}

	fn db(&self) -> MutexGuard<'_, Connection> {
		// A panic cannot leave SQLite half written, so a poisoned lock is still usable.
		self.conn.lock().unwrap_or_else(PoisonError::into_inner)
	}

	pub fn meta(&self, key: &str) -> Result<Option<String>> {
		Ok(self
			.db()
			.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
			.optional()?)
	}

	pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
		self.db().execute(
			"INSERT INTO meta VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2",
			[key, value],
		)?;
		Ok(())
	}

	pub fn meta_int(&self, key: &str) -> Result<Option<i64>> {
		Ok(self.meta(key)?.map(|v| v.parse()).transpose()?)
	}

	pub fn room(&self, account: &str, thread_id: &str) -> Result<Option<String>> {
		Ok(self
			.db()
			.query_row(
				"SELECT room_id FROM rooms WHERE account = ?1 AND thread_id = ?2",
				[account, thread_id],
				|r| r.get(0),
			)
			.optional()?)
	}

	pub fn add_room(&self, account: &str, thread_id: &str, room_id: &str) -> Result<()> {
		self.db().execute(
			"INSERT OR IGNORE INTO rooms VALUES (?1, ?2, ?3)",
			[account, thread_id, room_id],
		)?;
		Ok(())
	}

	/// The room a mail without threading headers belongs to, when its thread has none: the room of
	/// the account whose last received mail has the same sender (exact address) and subject (reply
	/// prefixes ignored) and came at most [`JOIN_WINDOW_SECS`] before it, the most recent one if
	/// several do. The thread is then recorded as that room's too, so later mail of the thread, such as
	/// the owner's replies, lands there. Mail with headers is never moved: the server's threading holds.
	pub fn join_room(&self, arrival: &Arrival<'_>) -> Result<Option<String>> {
		if !arrival.headerless {
			return Ok(None);
		}
		let subject = normalize_subject(arrival.subject);
		if subject.is_empty() {
			return Ok(None);
		}
		let sender = arrival.sender.to_lowercase();
		let since = arrival.received_at.saturating_sub(JOIN_WINDOW_SECS);
		let found = {
			let db = self.db();
			let mut query = db.prepare(
				"SELECT room_id, headers FROM emails WHERE account = ?1 AND outgoing = 0 AND received_at >= ?2 \
				 ORDER BY received_at DESC, rowid DESC",
			)?;
			let mut rows = query.query(params![arrival.account, since])?;
			let mut seen = HashSet::new();
			let mut found = None;
			while let Some(row) = rows.next()? {
				let room: String = row.get(0)?;
				// Newest first, so the first mail of a room is its last one.
				if !seen.insert(room.clone()) {
					continue;
				}
				let headers: Option<Headers> = serde_json::from_str(&row.get::<_, String>(1)?).ok();
				let last_sender = headers
					.as_ref()
					.and_then(|h| h.from.first())
					.and_then(|a| a.email.as_deref());
				if last_sender.is_some_and(|s| s.to_lowercase() == sender)
					&& headers.is_some_and(|h| normalize_subject(&h.subject) == subject)
				{
					found = Some(room);
					break;
				}
			}
			found
		};
		if let Some(room) = &found {
			self.add_room(arrival.account, arrival.thread_id, room)?;
		}
		Ok(found)
	}

	pub fn account_of_room(&self, room_id: &str) -> Result<Option<String>> {
		Ok(self
			.db()
			.query_row("SELECT account FROM rooms WHERE room_id = ?1 LIMIT 1", [room_id], |r| {
				r.get(0)
			})
			.optional()?)
	}

	fn exists(&self, sql: &str, args: impl rusqlite::Params) -> Result<bool> {
		Ok(self.db().query_row(sql, args, |r| r.get(0))?)
	}

	pub fn has_ghost(&self, mxid: &str) -> Result<bool> {
		self.exists("SELECT EXISTS (SELECT 1 FROM ghosts WHERE mxid = ?1)", [mxid])
	}

	pub fn add_ghost(&self, mxid: &str) -> Result<()> {
		self.db().execute("INSERT OR IGNORE INTO ghosts VALUES (?1)", [mxid])?;
		Ok(())
	}

	pub fn is_joined(&self, room_id: &str, mxid: &str) -> Result<bool> {
		self.exists(
			"SELECT EXISTS (SELECT 1 FROM joined WHERE room_id = ?1 AND mxid = ?2)",
			[room_id, mxid],
		)
	}

	pub fn set_joined(&self, room_id: &str, mxid: &str) -> Result<()> {
		self.db()
			.execute("INSERT OR IGNORE INTO joined VALUES (?1, ?2)", [room_id, mxid])?;
		Ok(())
	}

	pub fn forget_joined(&self, room_id: &str, mxid: &str) -> Result<()> {
		self.db()
			.execute("DELETE FROM joined WHERE room_id = ?1 AND mxid = ?2", [room_id, mxid])?;
		Ok(())
	}

	pub fn seen(&self, account: &str, email_id: &str) -> Result<bool> {
		self.exists(
			"SELECT EXISTS (SELECT 1 FROM emails WHERE account = ?1 AND email_id = ?2)",
			[account, email_id],
		)
	}

	/// True if the same message is already bridged under another id (servers re-id mail when threads merge).
	pub fn seen_fingerprint(&self, account: &str, fingerprint: &str) -> Result<bool> {
		self.exists(
			"SELECT EXISTS (SELECT 1 FROM emails WHERE account = ?1 AND fingerprint = ?2)",
			[account, fingerprint],
		)
	}

	/// Records a bridged email and its events in one transaction.
	pub fn add_email(&self, record: &Record<'_>) -> Result<()> {
		let mut db = self.db();
		let tx = db.transaction()?;
		insert(&tx, record)?;
		tx.commit()?;
		Ok(())
	}

	pub fn headers(&self, account: &str, email_id: &str) -> Result<Option<Headers>> {
		let json: Option<String> = self
			.db()
			.query_row(
				"SELECT headers FROM emails WHERE account = ?1 AND email_id = ?2",
				[account, email_id],
				|r| r.get(0),
			)
			.optional()?;
		Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
	}

	/// Stores one owner event for the worker, fixing which email it answers. A redelivered event id changes nothing.
	///
	/// The target is the email behind the replied-to event, or else the latest received email that
	/// was already in the room when the owner wrote. Mail arriving afterwards cannot redirect a reply.
	pub fn enqueue(&self, event_id: &str, room_id: &str, account: &str, ts_ms: i64, intake: &Intake) -> Result<()> {
		let db = self.db();
		let (target, reply_all, body, notice): (Option<String>, bool, &str, Option<&str>) = match intake {
			Intake::Reject(reason) => (None, false, "", Some(reason)),
			Intake::Reply {
				text,
				reply_all,
				in_reply_to,
			} => {
				let target: Option<String> = match in_reply_to {
					Some(event) => db
						.query_row(
							"SELECT e.email_id FROM events v JOIN emails e USING (account, email_id) \
							 WHERE v.event_id = ?1 AND e.room_id = ?2",
							[event.as_str(), room_id],
							|r| r.get(0),
						)
						.optional()?,
					None => db
						.query_row(
							"SELECT email_id FROM emails WHERE room_id = ?1 AND outgoing = 0 AND posted_ms <= ?2 \
							 ORDER BY received_at DESC, posted_ms DESC LIMIT 1",
							params![room_id, ts_ms],
							|r| r.get(0),
						)
						.optional()?,
				};
				let queued: i64 =
					db.query_row("SELECT count(*) FROM outbox WHERE state = 'queued'", [], |r| r.get(0))?;
				match target {
					None => (
						None,
						false,
						"",
						Some("Not sent: no email matches. Reply to the email message you mean."),
					),
					Some(_) if queued >= MAX_QUEUED => {
						(None, false, "", Some("Not sent: too many replies are waiting."))
					}
					Some(target) => (Some(target), *reply_all, text, None),
				}
			}
		};
		let state = if notice.is_some() {
			SendState::Failed
		} else {
			SendState::Queued
		};
		db.execute(
			"INSERT OR IGNORE INTO outbox VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
			params![
				event_id,
				room_id,
				account,
				target,
				reply_all,
				body,
				ts_ms,
				state.as_str(),
				notice
			],
		)?;
		Ok(())
	}

	pub fn next_queued(&self) -> Result<Option<Outgoing>> {
		Ok(self
			.db()
			.query_row(
				"SELECT event_id, room_id, account, target, reply_all, body, ts_ms FROM outbox \
				 WHERE state = 'queued' ORDER BY rowid LIMIT 1",
				[],
				|r| {
					Ok(Outgoing {
						event_id: r.get(0)?,
						room_id: r.get(1)?,
						account: r.get(2)?,
						target: r.get(3)?,
						reply_all: r.get(4)?,
						body: r.get(5)?,
						ts_ms: r.get(6)?,
					})
				},
			)
			.optional()?)
	}

	/// Must be committed before the send leaves the bridge, so a crash cannot cause a resend.
	pub fn mark_dispatched(&self, event_id: &str) -> Result<()> {
		let changed = self.db().execute(
			"UPDATE outbox SET state = 'dispatched' WHERE event_id = ?1 AND state = 'queued'",
			[event_id],
		)?;
		anyhow::ensure!(changed == 1, "reply {event_id} was not queued");
		Ok(())
	}

	/// Ends a reply. The text is dropped: nothing is ever sent again.
	pub fn finish(&self, event_id: &str, state: SendState, notice: &str) -> Result<()> {
		anyhow::ensure!(
			matches!(state, SendState::Sent | SendState::Failed | SendState::Unknown),
			"not a final state"
		);
		self.db().execute(
			"UPDATE outbox SET state = ?2, notice = ?3, body = '' WHERE event_id = ?1",
			[event_id, state.as_str(), notice],
		)?;
		Ok(())
	}

	/// Records the sent email (so it is not mirrored back) together with the reply's final state.
	pub fn finish_sent(&self, record: &Record<'_>, thread_id: &str, event_id: &str, notice: &str) -> Result<()> {
		let mut db = self.db();
		let tx = db.transaction()?;
		tx.execute(
			"INSERT OR IGNORE INTO rooms VALUES (?1, ?2, ?3)",
			[record.account, thread_id, record.room_id],
		)?;
		insert(&tx, record)?;
		tx.execute(
			"UPDATE outbox SET state = 'sent', notice = ?2, body = '' WHERE event_id = ?1",
			[event_id, notice],
		)?;
		tx.commit()?;
		Ok(())
	}

	/// After a restart nobody knows what happened to in-flight sends.
	pub fn orphan_dispatched(&self, notice: &str) -> Result<()> {
		self.db().execute(
			"UPDATE outbox SET state = 'unknown', notice = ?1, body = '' WHERE state = 'dispatched'",
			[notice],
		)?;
		Ok(())
	}

	pub fn set_encrypted(&self, room_id: &str) -> Result<()> {
		self.db()
			.execute("INSERT OR IGNORE INTO encrypted VALUES (?1)", [room_id])?;
		Ok(())
	}

	pub fn is_encrypted(&self, room_id: &str) -> Result<bool> {
		self.exists("SELECT EXISTS (SELECT 1 FROM encrypted WHERE room_id = ?1)", [room_id])
	}

	pub fn any_encrypted(&self) -> Result<bool> {
		self.exists("SELECT EXISTS (SELECT 1 FROM encrypted)", [])
	}

	/// Keeps an event until it can be decrypted. Repeated deliveries are ignored.
	pub fn seal(&self, s: &SealedEvent) -> Result<()> {
		// A delivery repeated after the event was dealt with must not come back.
		self.db().execute(
			"INSERT OR IGNORE INTO sealed SELECT ?1, ?2, ?3, ?4, ?5 \
			 WHERE NOT EXISTS (SELECT 1 FROM outbox WHERE event_id = ?1)",
			params![s.event_id, s.room_id, s.account, s.ts_ms, s.event],
		)?;
		Ok(())
	}

	pub fn sealed(&self) -> Result<Vec<SealedEvent>> {
		let db = self.db();
		let mut stmt =
			db.prepare("SELECT event_id, room_id, account, ts_ms, event FROM sealed ORDER BY ts_ms, rowid")?;
		let rows = stmt
			.query_map([], |r| {
				Ok(SealedEvent {
					event_id: r.get(0)?,
					room_id: r.get(1)?,
					account: r.get(2)?,
					ts_ms: r.get(3)?,
					event: r.get(4)?,
				})
			})?
			.collect::<Result<_, _>>()?;
		Ok(rows)
	}

	pub fn unseal(&self, event_id: &str) -> Result<()> {
		self.db()
			.execute("DELETE FROM sealed WHERE event_id = ?1", [event_id])?;
		Ok(())
	}

	/// Records the room of a thread that history import made.
	pub fn add_uninvited_room(&self, account: &str, thread_id: &str, room_id: &str) -> Result<()> {
		let mut db = self.db();
		let tx = db.transaction()?;
		tx.execute(
			"INSERT OR IGNORE INTO rooms VALUES (?1, ?2, ?3)",
			[account, thread_id, room_id],
		)?;
		tx.execute("INSERT OR IGNORE INTO uninvited VALUES (?1)", [room_id])?;
		tx.commit()?;
		Ok(())
	}

	pub fn is_uninvited(&self, room_id: &str) -> Result<bool> {
		self.exists("SELECT EXISTS (SELECT 1 FROM uninvited WHERE room_id = ?1)", [room_id])
	}

	pub fn set_invited(&self, room_id: &str) -> Result<()> {
		self.db()
			.execute("DELETE FROM uninvited WHERE room_id = ?1", [room_id])?;
		Ok(())
	}

	/// Uninvited rooms whose history is complete, or all of them when `all` is set (import turned off).
	pub fn rooms_to_invite(&self, all: bool) -> Result<Vec<String>> {
		self.strings(
			"SELECT room_id FROM uninvited u WHERE ?1 OR NOT EXISTS (\
			 SELECT 1 FROM rooms r JOIN history h USING (account, thread_id) \
			 WHERE r.room_id = u.room_id AND h.done = 0) ORDER BY u.rowid",
			[all],
		)
	}

	/// The most recently posted bridged event of a room.
	pub fn last_event(&self, room_id: &str) -> Result<Option<String>> {
		Ok(self
			.db()
			.query_row(
				"SELECT v.event_id FROM events v JOIN emails e USING (account, email_id) \
				 WHERE e.room_id = ?1 ORDER BY v.rowid DESC LIMIT 1",
				[room_id],
				|r| r.get(0),
			)
			.optional()?)
	}

	/// Up to `limit` rooms the owner knows about that the space does not list yet.
	pub fn rooms_outside_space(&self, limit: u32) -> Result<Vec<String>> {
		self.strings(
			"SELECT DISTINCT room_id FROM rooms WHERE room_id NOT IN (SELECT room_id FROM spaced) \
			 AND room_id NOT IN (SELECT room_id FROM uninvited) LIMIT ?1",
			[limit],
		)
	}

	pub fn set_spaced(&self, room_id: &str) -> Result<()> {
		self.db()
			.execute("INSERT OR IGNORE INTO spaced VALUES (?1)", [room_id])?;
		Ok(())
	}

	fn strings(&self, sql: &str, args: impl rusqlite::Params) -> Result<Vec<String>> {
		let db = self.db();
		let mut stmt = db.prepare(sql)?;
		let rows = stmt.query_map(args, |r| r.get(0))?.collect::<Result<_, _>>()?;
		Ok(rows)
	}

	/// Replaces the import plan. Threads already partly imported keep their waiting emails; other
	/// waiting emails are dropped. `choose` gets the number of emails that count against the limit
	/// and the ids still listed, and returns what to add. The plan and its `key` are saved together.
	pub fn replan(
		&self,
		account: &str,
		key: &str,
		choose: impl FnOnce(usize, &HashSet<String>) -> Vec<Pending>,
	) -> Result<usize> {
		let mut db = self.db();
		let tx = db.transaction()?;
		tx.execute(
			"DELETE FROM history WHERE account = ?1 AND done = 0 AND thread_id NOT IN \
			 (SELECT thread_id FROM history WHERE account = ?1 AND done = 1)",
			[account],
		)?;
		let listed: HashSet<String> = tx
			.prepare("SELECT email_id FROM history WHERE account = ?1")?
			.query_map([account], |r| r.get(0))?
			.collect::<Result<_, _>>()?;
		let chosen = choose(listed.len(), &listed);
		for p in &chosen {
			tx.execute(
				"INSERT INTO history (account, email_id, thread_id, received_at) VALUES (?1, ?2, ?3, ?4)",
				params![account, p.email_id, p.thread_id, p.received_at],
			)?;
		}
		tx.execute(
			"INSERT INTO meta VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2",
			[&format!("history:{account}"), key],
		)?;
		tx.commit()?;
		Ok(chosen.len())
	}

	/// The next email to import: threads with fewer failures first, then the thread whose newest
	/// waiting mail is oldest, and inside a thread the oldest email. Homeservers order room lists by
	/// arrival, so the newest thread goes in last and ends up on top.
	pub fn next_history(&self, account: &str) -> Result<Option<Pending>> {
		self.pending(
			"SELECT email_id, thread_id, received_at, attempts FROM history h WHERE account = ?1 AND done = 0 \
			 ORDER BY attempts, (SELECT max(received_at) FROM history t WHERE t.account = h.account \
			 AND t.thread_id = h.thread_id AND t.done = 0), thread_id, received_at, email_id LIMIT 1",
			[account],
		)
	}

	/// The oldest waiting email of a thread received before `before`.
	pub fn earlier_history(&self, account: &str, thread_id: &str, before: i64) -> Result<Option<Pending>> {
		self.pending(
			"SELECT email_id, thread_id, received_at, attempts FROM history WHERE account = ?1 AND thread_id = ?2 \
			 AND done = 0 AND received_at < ?3 ORDER BY received_at, email_id LIMIT 1",
			params![account, thread_id, before],
		)
	}

	fn pending(&self, sql: &str, args: impl rusqlite::Params) -> Result<Option<Pending>> {
		Ok(self
			.db()
			.query_row(sql, args, |r| {
				Ok(Pending {
					email_id: r.get(0)?,
					thread_id: r.get(1)?,
					received_at: r.get(2)?,
					attempts: r.get(3)?,
				})
			})
			.optional()?)
	}

	/// Takes an email out of the plan: it is gone, excluded by now, or a copy of a bridged one.
	pub fn drop_history(&self, account: &str, email_id: &str) -> Result<()> {
		self.db().execute(
			"DELETE FROM history WHERE account = ?1 AND email_id = ?2 AND done = 0",
			[account, email_id],
		)?;
		Ok(())
	}

	/// Moves a thread behind all threads that failed less often, keeping its own order.
	pub fn defer_history(&self, account: &str, thread_id: &str) -> Result<()> {
		self.db().execute(
			"UPDATE history SET attempts = attempts + 1 WHERE account = ?1 AND thread_id = ?2 AND done = 0",
			[account, thread_id],
		)?;
		Ok(())
	}

	/// (imported, waiting) emails of an account.
	pub fn history_counts(&self, account: &str) -> Result<(i64, i64)> {
		Ok(self.db().query_row(
			"SELECT count(*) FILTER (WHERE done = 1), count(*) FILTER (WHERE done = 0) \
			 FROM history WHERE account = ?1",
			[account],
			|r| Ok((r.get(0)?, r.get(1)?)),
		)?)
	}

	/// (event id, room id, text) of notices still to be posted.
	pub fn pending_notices(&self) -> Result<Vec<(String, String, String)>> {
		let db = self.db();
		let mut stmt =
			db.prepare("SELECT event_id, room_id, notice FROM outbox WHERE notice IS NOT NULL ORDER BY rowid")?;
		let rows = stmt
			.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
			.collect::<Result<_, _>>()?;
		Ok(rows)
	}

	pub fn clear_notice(&self, event_id: &str) -> Result<()> {
		self.db()
			.execute("UPDATE outbox SET notice = NULL WHERE event_id = ?1", [event_id])?;
		Ok(())
	}

	pub fn send_state(&self, event_id: &str) -> Result<Option<SendState>> {
		let state: Option<String> = self
			.db()
			.query_row("SELECT state FROM outbox WHERE event_id = ?1", [event_id], |r| r.get(0))
			.optional()?;
		state.map(|s| SendState::parse(&s)).transpose()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn state() -> State {
		State::open(Path::new(":memory:")).unwrap()
	}

	fn add(state: &State, id: &str, received: i64, outgoing: bool, posted: i64) {
		state
			.add_email(&Record {
				account: "a@x.test",
				email_id: id,
				room_id: "!r",
				fingerprint: None,
				received_at: received,
				outgoing,
				posted_ms: posted,
				headers: &Headers::default(),
				events: &[format!("${id}")],
			})
			.unwrap();
	}

	fn target(state: &State, event: &str, ts: i64, in_reply_to: Option<&str>) -> Option<String> {
		let intake = Intake::Reply {
			text: "x".into(),
			reply_all: false,
			in_reply_to: in_reply_to.map(str::to_owned),
		};
		state.enqueue(event, "!r", "a@x.test", ts, &intake).unwrap();
		let found = state.next_queued().unwrap().map(|o| o.target);
		if found.is_some() {
			state.finish(event, SendState::Failed, "x").unwrap();
		}
		found
	}

	#[test]
	fn reply_target() {
		let s = state();
		add(&s, "first", 1, false, 100);
		add(&s, "mine", 2, true, 200);
		add(&s, "late", 3, false, 900);
		// The latest received email that was visible when the owner wrote.
		assert_eq!(target(&s, "$1", 500, None).as_deref(), Some("first"));
		assert_eq!(target(&s, "$2", 900, None).as_deref(), Some("late"));
		assert_eq!(target(&s, "$3", 900, Some("$first")).as_deref(), Some("first"));
		// Never a silent fallback to another email.
		assert_eq!(target(&s, "$4", 900, Some("$nothing")), None);
		assert_eq!(target(&s, "$5", 50, None), None);
		assert_eq!(s.send_state("$4").unwrap(), Some(SendState::Failed));
	}

	#[test]
	fn imported_mail_cannot_redirect_a_reply() {
		let s = state();
		add(&s, "live", 100, false, 1_000);
		let intake = Intake::Reply {
			text: "x".into(),
			reply_all: false,
			in_reply_to: None,
		};
		s.enqueue("$queued", "!r", "a@x.test", 2_000, &intake).unwrap();
		// Inserted later: older mail, own mail, and mail newer by date that the owner had not seen.
		add(&s, "old", 50, false, 3_000);
		add(&s, "mine", 500, true, 3_000);
		add(&s, "unseen", 600, false, 3_000);
		assert_eq!(s.next_queued().unwrap().unwrap().target, "live");
		s.finish("$queued", SendState::Failed, "x").unwrap();
		// A late transaction for a message written before the import.
		assert_eq!(target(&s, "$late", 2_000, None).as_deref(), Some("live"));
		// Mail date decides, not the order of insertion.
		add(&s, "older still", 10, false, 3_500);
		assert_eq!(target(&s, "$after", 4_000, None).as_deref(), Some("unseen"));
	}

	#[test]
	fn a_database_from_before_history_upgrades_in_place() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("old.db");
		{
			let s = State::open(&path).unwrap();
			s.add_room("a@x.test", "t", "!r").unwrap();
			add(&s, "first", 1, false, 100);
			s.db()
				.execute_batch("DROP TABLE history; DROP TABLE spaced; DROP TABLE uninvited;")
				.unwrap();
		}
		let s = State::open(&path).unwrap();
		assert!(s.seen("a@x.test", "first").unwrap());
		assert_eq!(s.rooms_outside_space(10).unwrap(), ["!r"]);
		assert_eq!(s.history_counts("a@x.test").unwrap(), (0, 0));
	}

	#[test]
	fn history_order_and_failures() {
		let s = state();
		let p = |id: &str, thread: &str, at: i64| Pending {
			email_id: id.into(),
			thread_id: thread.into(),
			received_at: at,
			attempts: 0,
		};
		let plan = vec![p("a1", "a", 1), p("a2", "a", 9), p("b1", "b", 5), p("b2", "b", 6)];
		assert_eq!(s.replan("a@x.test", "k", |_, _| plan).unwrap(), 4);
		let next = || s.next_history("a@x.test").unwrap().unwrap().email_id;
		assert_eq!(next(), "b1", "older thread first, so the newest arrives last");
		s.defer_history("a@x.test", "b").unwrap();
		assert_eq!(next(), "a1", "a failing thread must not block the others");
		s.defer_history("a@x.test", "a").unwrap();
		assert_eq!(next(), "b1", "a failed thread keeps its own order");
		add(&s, "b1", 5, false, 1);
		assert_eq!(next(), "b2");
		assert_eq!(s.history_counts("a@x.test").unwrap(), (1, 3));
		// A new plan keeps what is left of a started thread and drops unstarted ones.
		s.replan("a@x.test", "k2", |counted, listed| {
			assert_eq!(counted, 2);
			assert!(listed.contains("b2") && !listed.contains("a1"));
			Vec::new()
		})
		.unwrap();
		assert_eq!(s.history_counts("a@x.test").unwrap(), (1, 1));
		assert_eq!(s.meta("history:a@x.test").unwrap().as_deref(), Some("k2"));
	}

	const ACCOUNT: &str = "a@x.test";
	const DAY: i64 = 24 * 3600;
	const T0: i64 = 1_800_000_000;

	/// A bridged email from `from` in `room`, as the engine records it.
	fn mail(s: &State, id: &str, room: &str, from: &str, subject: &str, received: i64, outgoing: bool) {
		let headers = Headers {
			from: vec![crate::jmap::Address {
				name: None,
				email: Some(from.into()),
			}],
			subject: subject.into(),
			..Headers::default()
		};
		s.add_room(ACCOUNT, &format!("thread-of-{id}"), room).unwrap();
		s.add_email(&Record {
			account: ACCOUNT,
			email_id: id,
			room_id: room,
			fingerprint: None,
			received_at: received,
			outgoing,
			posted_ms: received,
			headers: &headers,
			events: &[],
		})
		.unwrap();
	}

	fn arrival<'a>(thread: &'a str, sender: &'a str, subject: &'a str, received: i64) -> Arrival<'a> {
		Arrival {
			account: ACCOUNT,
			thread_id: thread,
			sender,
			subject,
			received_at: received,
			headerless: true,
		}
	}

	const RECRUITER: &str = "wearesubvisual@emails.homerun.co";
	const SUBJECT: &str = "We received your application";

	#[test]
	fn mail_without_headers_joins_the_room_of_its_conversation() {
		let s = state();
		mail(&s, "first", "!room", RECRUITER, SUBJECT, T0, false);
		// The sender's address and the subject differ only in case, prefixes and spacing.
		let again = arrival(
			"t2",
			"WeAreSubvisual@Emails.Homerun.co",
			" RE:  we received your APPLICATION",
			T0 + DAY,
		);
		assert_eq!(s.join_room(&again).unwrap().as_deref(), Some("!room"));
		// The thread belongs to the room now, for the mail that follows in it.
		assert_eq!(s.room(ACCOUNT, "t2").unwrap().as_deref(), Some("!room"));
		// The owner's reply is threaded onto the headerless mail, so it lands in thread t2.
		mail(&s, "second", "!room", RECRUITER, SUBJECT, T0 + DAY, false);
		mail(
			&s,
			"mine",
			"!room",
			"me@x.test",
			"Re: We received your application",
			T0 + DAY + 60,
			true,
		);
		assert_eq!(s.room(ACCOUNT, "t2").unwrap().as_deref(), Some("!room"));
		// A third headerless mail still finds the room, now through the second one.
		let third = arrival("t3", RECRUITER, SUBJECT, T0 + 2 * DAY);
		assert_eq!(s.join_room(&third).unwrap().as_deref(), Some("!room"));
		assert_eq!(s.room(ACCOUNT, "t3").unwrap().as_deref(), Some("!room"));
	}

	#[test]
	fn mail_that_does_not_match_gets_its_own_room() {
		let s = state();
		mail(&s, "first", "!room", RECRUITER, SUBJECT, T0, false);
		let none = |a: Arrival<'_>| {
			assert_eq!(s.join_room(&a).unwrap(), None, "{a:?}");
			assert_eq!(s.room(ACCOUNT, a.thread_id).unwrap(), None, "{a:?}");
		};
		none(arrival("t", "someone.else@homerun.co", SUBJECT, T0 + DAY));
		none(arrival("t", "xwearesubvisual@emails.homerun.co", SUBJECT, T0 + DAY));
		none(arrival("t", RECRUITER, "Your interview", T0 + DAY));
		none(arrival("t", RECRUITER, "We received your application today", T0 + DAY));
		none(arrival("t", RECRUITER, "", T0 + DAY));
		none(arrival("t", RECRUITER, "Re:", T0 + DAY));
		none(arrival("t", RECRUITER, SUBJECT, T0 + 30 * DAY + 1));
		none(Arrival {
			headerless: false,
			..arrival("t", RECRUITER, SUBJECT, T0 + DAY)
		});
		none(Arrival {
			account: "other@x.test",
			..arrival("t", RECRUITER, SUBJECT, T0 + DAY)
		});
		// The window is 30 days, inclusive.
		assert_eq!(
			s.join_room(&arrival("edge", RECRUITER, SUBJECT, T0 + 30 * DAY))
				.unwrap()
				.as_deref(),
			Some("!room")
		);
	}

	#[test]
	fn only_received_mail_counts_and_the_last_one_decides() {
		let s = state();
		// A room of the owner's own mail never takes someone else's.
		mail(&s, "mine", "!mine", "me@x.test", SUBJECT, T0, true);
		assert_eq!(
			s.join_room(&arrival("t1", "me@x.test", SUBJECT, T0 + DAY)).unwrap(),
			None
		);
		// Someone else wrote last in this room.
		mail(&s, "r1", "!busy", RECRUITER, SUBJECT, T0, false);
		mail(&s, "r2", "!busy", "colleague@homerun.co", SUBJECT, T0 + 60, false);
		assert_eq!(s.join_room(&arrival("t2", RECRUITER, SUBJECT, T0 + DAY)).unwrap(), None);
		// A mail already recorded without headers (a placeholder) is no match.
		s.add_email(&Record {
			account: ACCOUNT,
			email_id: "broken",
			room_id: "!broken",
			fingerprint: None,
			received_at: T0,
			outgoing: false,
			posted_ms: 1,
			headers: &Headers::default(),
			events: &[],
		})
		.unwrap();
		assert_eq!(s.join_room(&arrival("t3", "", "", T0 + DAY)).unwrap(), None);
	}

	#[test]
	fn the_most_recent_candidate_wins() {
		for order in [false, true] {
			let s = state();
			let rooms = [("!old", "old", T0), ("!new", "new", T0 + 5 * DAY)];
			for (room, id, at) in if order { [rooms[1], rooms[0]] } else { rooms } {
				mail(&s, id, room, RECRUITER, SUBJECT, at, false);
			}
			let found = s.join_room(&arrival("t", RECRUITER, SUBJECT, T0 + 6 * DAY)).unwrap();
			assert_eq!(found.as_deref(), Some("!new"), "inserted newest first: {order}");
			// Only the older one is still in the window later: it is the only candidate then.
			let later = arrival("t-later", RECRUITER, SUBJECT, T0 + 33 * DAY);
			assert_eq!(s.join_room(&later).unwrap().as_deref(), Some("!new"));
			let much_later = arrival("t-much", RECRUITER, SUBJECT, T0 + 36 * DAY);
			assert_eq!(s.join_room(&much_later).unwrap(), None);
		}
	}

	#[test]
	fn a_thread_with_a_room_keeps_it() {
		let s = state();
		mail(&s, "first", "!room", RECRUITER, SUBJECT, T0, false);
		s.add_room(ACCOUNT, "t", "!elsewhere").unwrap();
		// The engine does not ask when the thread has a room; if it did, the room would not change.
		s.join_room(&arrival("t", RECRUITER, SUBJECT, T0 + DAY)).unwrap();
		assert_eq!(s.room(ACCOUNT, "t").unwrap().as_deref(), Some("!elsewhere"));
	}

	#[test]
	fn a_reply_is_dispatched_once() {
		let s = state();
		add(&s, "first", 1, false, 100);
		let intake = Intake::Reply {
			text: "x".into(),
			reply_all: false,
			in_reply_to: None,
		};
		s.enqueue("$e", "!r", "a@x.test", 200, &intake).unwrap();
		s.mark_dispatched("$e").unwrap();
		assert!(s.mark_dispatched("$e").is_err());
		s.orphan_dispatched("restart").unwrap();
		// A redelivered transaction must not queue it again.
		s.enqueue("$e", "!r", "a@x.test", 200, &intake).unwrap();
		assert_eq!(s.send_state("$e").unwrap(), Some(SendState::Unknown));
		assert!(s.next_queued().unwrap().is_none());
		assert!(s.finish("$e", SendState::Queued, "x").is_err());
	}

	#[test]
	fn duplicate_email_is_refused() {
		let s = state();
		add(&s, "a", 1, false, 1);
		let again = Record {
			account: "a@x.test",
			email_id: "a",
			room_id: "!r",
			fingerprint: None,
			received_at: 1,
			outgoing: false,
			posted_ms: 1,
			headers: &Headers::default(),
			events: &[],
		};
		assert!(s.add_email(&again).is_err());
	}
}
