//! The bridge's own database. Dedupe lives in UNIQUE constraints, not in application code.
//! Message bodies are not stored, except the owner's reply while it waits to be sent.

use crate::{appservice::Intake, mail::Headers};
use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex, sync::MutexGuard, sync::PoisonError};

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
