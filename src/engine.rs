//! The single worker. Syncing and sending share one task, so a sent reply is recorded
//! before sync can see it in the mailbox. That ordering is what prevents echoes.

mod history;
mod space;

use crate::{
	appservice::{Intake, classify_decrypted},
	config::{Account, Config},
	crypto::{Crypto, Sealed},
	digest,
	jmap::{Email, Identity, JmapError, Mailboxes, PAGE, Part, Reply, Session, Submission, valid_id},
	mail::{self, Headers},
	matrix::{Matrix, MatrixError},
	now_ms,
	state::{Arrival, Outgoing, Record, SendState, State},
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
	collections::{HashMap, HashSet},
	sync::Arc,
	time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// A reply older than this is dropped: nobody expects an email to leave hours later.
const SEND_TTL_MS: i64 = 10 * 60 * 1000;
/// Change batches handled before sends get a turn again.
const BATCHES_PER_TICK: u32 = 10;
/// Recovery looks this far behind the last complete sync.
const RECOVERY_OVERLAP: i64 = 3600;
const MAX_ATTACHMENTS: usize = 10;
const RETRY_CAP: Duration = Duration::from_secs(300);
/// Stalwart bans an address after repeated failed logins.
const AUTH_RETRY: Duration = Duration::from_secs(3600);
/// How long an encrypted reply waits for its key.
const DECRYPT_WAIT_MS: i64 = 2 * 60 * 1000;
const UNKNOWN_NOTICE: &str = "It is not known whether this reply was sent. It will not be retried. Check the Sent folder in a mail client before writing it again.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
	Received,
	/// Sent from another client in a thread that has a room.
	Sent,
	Skip,
}

fn verdict(email: &Email, boxes: &Mailboxes, thread_bridged: bool) -> Verdict {
	let in_box = |id: &str| email.mailbox_ids.get(id).copied().unwrap_or(false);
	let flagged = |k: &str| email.keywords.as_ref().is_some_and(|all| all.contains_key(k));
	if boxes.excluded.iter().any(|id| in_box(id)) || flagged("$draft") || flagged("$junk") {
		Verdict::Skip
	} else if in_box(&boxes.inbox) {
		Verdict::Received
	} else if thread_bridged && boxes.sent.as_deref().is_some_and(in_box) {
		Verdict::Sent
	} else {
		Verdict::Skip
	}
}

fn unix(utc_date: &str) -> Result<i64> {
	Ok(OffsetDateTime::parse(utc_date, &Rfc3339)
		.context("invalid date from the mail server")?
		.unix_timestamp())
}

fn utc_date(unix: i64) -> Result<String> {
	Ok(OffsetDateTime::from_unix_timestamp(unix)?.format(&Rfc3339)?)
}

fn notice(body: impl Into<String>) -> Value {
	json!({ "msgtype": "m.notice", "body": body.into() })
}

fn file_name(part: &Part) -> String {
	let name = mail::line(part.name.as_deref().unwrap_or_default()).replace(['/', '\\'], "_");
	let name: String = name.chars().take(120).collect();
	if name.is_empty() { "attachment".into() } else { name }
}

/// The claimed type if it is a plain `type/subtype`, else the generic one.
fn mime(part: &Part) -> &str {
	let token = |s: &str| {
		!s.is_empty()
			&& s.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
	};
	part.kind
		.as_deref()
		.filter(|k| k.len() <= 127 && k.split_once('/').is_some_and(|(a, b)| token(a) && token(b)))
		.unwrap_or("application/octet-stream")
}

/// Context marking room setup failures, which stall the account instead of dropping mail.
#[derive(Debug)]
struct Setup;

impl std::fmt::Display for Setup {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("cannot prepare the Matrix room")
	}
}

/// Only new mail from someone else can join a room it was not threaded into. Imported mail keeps
/// the grouping of whole threads, and the owner's own mail follows the thread it answers.
fn may_join(post: Post, verdict: Verdict, outgoing: bool) -> bool {
	post == Post::Live && verdict == Verdict::Received && !outgoing
}

/// Identifies a message across the ids a server may give it.
fn fingerprint(email: &Email) -> Option<String> {
	email
		.message_id
		.as_ref()
		.map(|m| digest(&[&m.join(" "), &email.received_at, &email.size.to_string()]))
}

/// The event timestamp: the mail date for imported mail, the homeserver's clock otherwise.
fn dated(post: Post, received: i64) -> Option<i64> {
	(post == Post::History).then(|| received.saturating_mul(1000))
}

/// Failures that belong to one email, so retrying would stall the account forever.
fn permanent(error: &anyhow::Error) -> bool {
	error.downcast_ref::<Setup>().is_none()
		&& (matches!(error.downcast_ref(), Some(MatrixError::Refused { .. }))
			|| matches!(error.downcast_ref(), Some(JmapError::Malformed)))
}

#[derive(Clone)]
struct Linked {
	session: Session,
	identities: Vec<Identity>,
	/// The account address and every identity address, lowercased.
	own: HashSet<String>,
}

/// How an email is posted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Post {
	/// New mail: dated now, with the owner in the room.
	Live,
	/// Imported mail: dated as the email, and quiet.
	History,
}

#[derive(Default)]
struct Schedule {
	due: Option<Instant>,
	failures: u32,
	/// The last sync left no changes waiting.
	caught_up: bool,
}

impl Schedule {
	fn waiting(&self) -> bool {
		self.due.is_some_and(|due| Instant::now() < due)
	}

	/// Exponential backoff after one more failure.
	fn failed(&mut self, poll: Duration) -> Duration {
		self.failures = self.failures.saturating_add(1);
		poll.saturating_mul(1 << self.failures.min(6)).min(RETRY_CAP)
	}
}

pub struct Engine {
	config: Arc<Config>,
	accounts: Vec<Account>,
	state: Arc<State>,
	matrix: Matrix,
	linked: HashMap<String, Linked>,
	schedule: HashMap<String, Schedule>,
	history: HashMap<String, Schedule>,
	space: Schedule,
	crypto: Option<Arc<Crypto>>,
	/// Time between syncs of one account.
	pub poll: Duration,
	/// Longest stretch of history import in one tick, after which live mail and replies get a turn.
	/// At least one email is imported.
	pub history_slice: Duration,
}

impl Engine {
	pub fn new(config: Arc<Config>, accounts: Vec<Account>, state: Arc<State>) -> Result<Self> {
		Ok(Self {
			matrix: Matrix::new(&config)?,
			poll: config.poll,
			config,
			accounts,
			state,
			linked: HashMap::new(),
			schedule: HashMap::new(),
			history: HashMap::new(),
			space: Schedule::default(),
			crypto: None,
			history_slice: Duration::from_secs(2),
		})
	}

	/// Startup checks. The mail server may be down; the homeserver tokens must work.
	pub async fn start(&mut self) -> Result<()> {
		self.matrix.check_tokens().await?;
		if self.config.encrypt {
			let crypto = Arc::new(Crypto::open(&self.config, &self.matrix.bot(), self.state.clone()).await?);
			self.matrix.set_crypto(crypto.clone());
			self.crypto = Some(crypto);
		} else {
			// Posting there without keys would leak mail into an encrypted room in the clear.
			anyhow::ensure!(
				!self.state.any_encrypted()?,
				"encrypted rooms exist: set MMB_ENCRYPT=true"
			);
		}
		self.state.orphan_dispatched(UNKNOWN_NOTICE)?;
		Ok(())
	}

	/// One round of work. An error means "try again later"; no state is lost.
	pub async fn tick(&mut self) -> Result<()> {
		self.open_sealed().await?;
		self.flush_notices().await?;
		let sent = self.send_next().await;
		self.flush_notices().await?;
		for account in self.accounts.clone() {
			let schedule = self.schedule.entry(account.address.clone()).or_default();
			if schedule.waiting() {
				continue;
			}
			let result = self.sync(&account).await;
			let poll = self.poll;
			let schedule = self.schedule.entry(account.address.clone()).or_default();
			schedule.caught_up = matches!(result, Ok(false));
			let wait = match result {
				Ok(more) => {
					schedule.failures = 0;
					if more { Duration::ZERO } else { poll }
				}
				Err(e) => {
					self.linked.remove(&account.address);
					tracing::error!(account = %account.address, error = %format!("{e:#}"), "sync failed; will retry");
					let backoff = schedule.failed(poll);
					if matches!(e.downcast_ref(), Some(JmapError::Auth)) {
						AUTH_RETRY
					} else {
						backoff
					}
				}
			};
			schedule.due = Some(Instant::now() + wait);
		}
		self.import().await;
		self.organise().await;
		sent
	}

	async fn link(&mut self, account: &Account) -> Result<Linked> {
		if let Some(linked) = self.linked.get(&account.address) {
			return Ok(linked.clone());
		}
		let session = Session::connect(&self.config.jmap, account).await?;
		let identities = session.identities().await?;
		let mut own: HashSet<String> = identities.iter().map(|i| i.email.to_lowercase()).collect();
		own.insert(account.address.clone());
		let linked = Linked {
			session,
			identities,
			own,
		};
		self.linked.insert(account.address.clone(), linked.clone());
		Ok(linked)
	}

	/// Fetches new keys and turns the owner's encrypted messages into queued replies.
	async fn open_sealed(&self) -> Result<()> {
		let Some(crypto) = &self.crypto else {
			return Ok(());
		};
		// Mail must keep arriving if this fails; it is tried again next tick.
		if let Err(e) = crypto.sync().await {
			tracing::error!(error = %format!("{e:#}"), "cannot fetch keys; will retry");
		}
		for sealed in self.state.sealed()? {
			let intake = match crypto.decrypt(&sealed.room_id, &sealed.event).await {
				Ok((kind, content)) => classify_decrypted(&kind, &content),
				Err(Sealed::Never(reason)) => Some(Intake::Reject(reason.into())),
				Err(Sealed::Later(why)) => {
					if now_ms().saturating_sub(sealed.ts_ms) < DECRYPT_WAIT_MS {
						continue;
					}
					tracing::warn!(room = %sealed.room_id, error = %why, "cannot decrypt a message");
					Some(Intake::Reject(
						"Not sent: the bridge could not decrypt the message. Send it again.".into(),
					))
				}
			};
			if let Some(intake) = intake {
				self.state.enqueue(
					&sealed.event_id,
					&sealed.room_id,
					&sealed.account,
					sealed.ts_ms,
					&intake,
				)?;
			}
			// After the reply is queued, so a crash between the two cannot lose it.
			self.state.unseal(&sealed.event_id)?;
		}
		Ok(())
	}

	/// Returns true if more changes are waiting.
	async fn sync(&mut self, account: &Account) -> Result<bool> {
		let linked = self.link(account).await?;
		let boxes = linked.session.mailboxes().await?;
		let address = account.address.as_str();
		let key = |name: &str| format!("{name}:{address}");
		let started = now_ms() / 1000;
		// Written before anything else, so a crash during the first sync keeps the same cutoff.
		let cutoff = match self.state.meta_int(&key("cutoff"))? {
			Some(cutoff) => cutoff,
			None => {
				self.state.set_meta(&key("cutoff"), &started.to_string())?;
				started
			}
		};
		let Some(mut state) = self.state.meta(&key("state"))? else {
			if self.config.backfill > 0 {
				let mut ids = linked
					.session
					.query(None, Some(&boxes.inbox), false, 0, self.config.backfill)
					.await?;
				ids.reverse();
				self.batch(address, &linked, &boxes, &ids, None).await?;
			}
			// Also picks up mail that arrived while an earlier first run was failing.
			self.recover(address, &linked, &boxes, cutoff).await?;
			tracing::info!(account = address, "account initialised");
			return Ok(false);
		};
		for _ in 0..BATCHES_PER_TICK {
			let changes = match linked.session.changes(&state).await {
				Ok(changes) => changes,
				Err(JmapError::StateLost) => {
					tracing::warn!(account = address, "mail state lost; resynchronising recent mail");
					self.recover(address, &linked, &boxes, cutoff).await?;
					return Ok(false);
				}
				Err(e) => return Err(e.into()),
			};
			self.batch(address, &linked, &boxes, &changes.ids, Some(cutoff)).await?;
			// Advanced only after every email of the batch is in Matrix.
			state = changes.new_state;
			self.state.set_meta(&key("state"), &state)?;
			if !changes.has_more {
				self.state.set_meta(&key("synced"), &started.to_string())?;
				return Ok(false);
			}
		}
		Ok(true)
	}

	/// Reads mail received since shortly before the last complete sync and takes a fresh state, for a
	/// first run or a lost state. Older mail stays out and bridged mail is recognised by id, so
	/// nothing floods the rooms.
	async fn recover(&mut self, address: &str, linked: &Linked, boxes: &Mailboxes, cutoff: i64) -> Result<()> {
		let started = now_ms() / 1000;
		// Taken first: whatever changes during the scan is reported again afterwards.
		let state = linked.session.state().await?;
		let synced = self.state.meta_int(&format!("synced:{address}"))?.unwrap_or(cutoff);
		let after = cutoff.max(synced - RECOVERY_OVERLAP);
		let date = utc_date(after)?;
		let mut position = 0;
		loop {
			let ids = linked.session.query(Some(&date), None, true, position, PAGE).await?;
			if ids.is_empty() {
				break;
			}
			position += ids.len();
			self.batch(address, linked, boxes, &ids, Some(after)).await?;
		}
		self.state
			.set_meta(&format!("synced:{address}"), &started.to_string())?;
		self.state.set_meta(&format!("state:{address}"), &state)?;
		Ok(())
	}

	/// Bridges the eligible emails among `ids`, oldest first. `cutoff` is `None` only for backfill.
	async fn batch(
		&mut self,
		account: &str,
		linked: &Linked,
		boxes: &Mailboxes,
		ids: &[String],
		cutoff: Option<i64>,
	) -> Result<()> {
		let mut fresh = Vec::new();
		for id in ids {
			if !self.state.seen(account, id)? {
				fresh.push(id.clone());
			}
		}
		if fresh.is_empty() {
			return Ok(());
		}
		let mut emails = Vec::new();
		for email in linked.session.metadata(&fresh).await? {
			let received = unix(&email.received_at)?;
			if cutoff.is_none_or(|cutoff| received >= cutoff) {
				emails.push((received, email));
			}
		}
		emails.sort_by_key(|(received, _)| *received);
		for (received, meta) in emails {
			// Older mail of this thread that still waits for import goes in first, to keep the room in order.
			self.import_earlier(account, linked, boxes, &meta, received).await?;
			// Not recorded when skipped: a draft or junked mail may still move somewhere that counts.
			let bridged = self.state.room(account, &meta.thread_id)?.is_some();
			let verdict = verdict(&meta, boxes, bridged);
			if verdict == Verdict::Skip || self.state.seen(account, &meta.id)? {
				continue;
			}
			let fingerprint = fingerprint(&meta);
			if let Some(f) = &fingerprint
				&& self.state.seen_fingerprint(account, f)?
			{
				continue;
			}
			match self.mirror(account, linked, &meta, verdict, received, Post::Live).await {
				Ok(()) => {}
				Err(e) if permanent(&e) => {
					tracing::error!(account, email = %meta.id, error = %format!("{e:#}"), "cannot bridge email");
					self.placeholder(account, &meta, received, Post::Live).await?;
				}
				Err(e) => return Err(e),
			}
		}
		Ok(())
	}

	/// Room of a thread, created on first use. Live mail needs the owner in it (invited, and joined
	/// when double puppeting). A room made for history stays without the owner until it is filled, so
	/// the import notifies nobody.
	async fn room(&self, account: &str, thread: &str, subject: &str, post: Post) -> Result<String> {
		let room = match self.state.room(account, thread)? {
			Some(room) => room,
			None => {
				anyhow::ensure!(valid_id(thread), "invalid thread id from the mail server");
				let alias = format!("{}{}_{thread}", crate::config::GHOST_PREFIX, digest(&[account]));
				let name = mail::line(subject);
				let name = if name.is_empty() { "(no subject)".into() } else { name };
				let topic =
					format!("Email thread of {account}. Replies go to the sender only; !replyall includes everyone.");
				let live = post == Post::Live;
				let room = self.matrix.create_room(&alias, &name, &topic, live).await?;
				if live {
					self.state.add_room(account, thread, &room)?;
				} else {
					self.state.add_uninvited_room(account, thread, &room)?;
				}
				room
			}
		};
		if post == Post::Live {
			if self.state.is_uninvited(&room)? {
				self.welcome(&room).await?;
			} else {
				self.ensure_owner(&room).await?;
			}
		}
		Ok(room)
	}

	async fn ensure_owner(&self, room: &str) -> Result<()> {
		let owner = &self.config.owner;
		if !self.state.is_joined(room, owner)? {
			self.matrix.invite(room, owner).await?;
			if self.config.doublepuppet_token.is_some() {
				self.matrix.join(room, owner).await?;
			}
			self.state.set_joined(room, owner)?;
		}
		Ok(())
	}

	/// The ghost for a sender address, in the room. Falls back to the bot if the homeserver refuses it,
	/// so an odd address cannot block the mailbox; the From line still names the sender.
	async fn ghost(&self, room: &str, address: &str) -> Result<String> {
		let localpart = mail::ghost_localpart(address);
		let mxid = self.config.mxid(&localpart);
		let setup = async {
			if !self.state.has_ghost(&mxid)? {
				self.matrix.register(&localpart).await?;
				// The address, not the sender's chosen name, so nobody can pose as someone else.
				self.matrix.set_display_name(&mxid, &mail::line(address)).await?;
				self.state.add_ghost(&mxid)?;
			}
			if !self.state.is_joined(room, &mxid)? {
				self.matrix.invite(room, &mxid).await?;
				self.matrix.join(room, &mxid).await?;
				self.state.set_joined(room, &mxid)?;
			}
			anyhow::Ok(())
		}
		.await;
		match setup {
			Ok(()) => Ok(mxid),
			Err(e) if matches!(e.downcast_ref(), Some(MatrixError::Refused { .. })) => {
				tracing::warn!(error = %format!("{e:#}"), "cannot use a ghost; posting as the bot");
				Ok(self.matrix.bot())
			}
			Err(e) => Err(e),
		}
	}

	/// Content of one attachment message: the uploaded file, or a notice saying why there is none.
	async fn attachment(&self, linked: &Linked, room: &str, user: &str, part: &Part) -> Result<Value> {
		let name = file_name(part);
		let skipped = |why: &str| Ok(notice(format!("[attachment {name} not bridged: {why}]")));
		let max = self.config.max_attachment;
		if usize::try_from(part.size).map_or(true, |size| size > max) {
			return skipped("larger than the size limit");
		}
		let Some(blob) = &part.blob_id else {
			return skipped("no content");
		};
		let Some(data) = linked.session.download(blob, max).await? else {
			return skipped("larger than the size limit or gone");
		};
		let size = data.len();
		let mime = mime(part);
		match self.matrix.attach(room, user, &name, mime, data).await {
			Ok((key, source)) => Ok(json!({
				// Always a file: nothing from an email is rendered inline.
				"msgtype": "m.file",
				"body": name,
				(key): source,
				"info": { "mimetype": mime, "size": size },
			})),
			Err(MatrixError::Refused { .. }) => skipped("the homeserver refused it"),
			Err(e) => Err(e.into()),
		}
	}

	async fn mirror(
		&mut self,
		account: &str,
		linked: &Linked,
		meta: &Email,
		verdict: Verdict,
		received: i64,
		post: Post,
	) -> Result<()> {
		// Gone between listing and reading.
		let Some(email) = linked.session.email(&meta.id).await? else {
			return Ok(());
		};
		let headers = Headers::of(&email);
		let sender = headers.from.first().and_then(|a| a.email.clone());
		let outgoing =
			verdict == Verdict::Sent || sender.as_ref().is_some_and(|s| linked.own.contains(&s.to_lowercase()));
		if may_join(post, verdict, outgoing)
			&& let Some(sender) = &sender
			&& self.state.room(account, &meta.thread_id)?.is_none()
		{
			let arrival = Arrival {
				account,
				thread_id: &meta.thread_id,
				sender,
				subject: &headers.subject,
				received_at: received,
				headerless: email.headerless(),
			};
			if let Some(room) = self.state.join_room(&arrival)? {
				tracing::info!(account, thread = %meta.thread_id, %room, "mail without threading headers joins an existing room");
			}
		}
		let room = self
			.room(account, &meta.thread_id, &headers.subject, post)
			.await
			.context(Setup)?;
		let user = match &sender {
			Some(address) if verdict == Verdict::Received => self.ghost(&room, address).await?,
			_ => self.matrix.bot(),
		};
		let attachments = email.attachments.as_deref().unwrap_or_default();
		let mut contents = Vec::new();
		let rendered = mail::render(&headers, &mail::body_text(&email));
		// Notices do not notify, so imported mail added to a room the owner is in stays quiet.
		let quiet = post == Post::History && !self.state.is_uninvited(&room)?;
		contents.push(if verdict == Verdict::Sent {
			notice(format!("Sent from another mail client:\n{rendered}"))
		} else if quiet {
			notice(rendered)
		} else {
			json!({ "msgtype": "m.text", "body": rendered })
		});
		for part in attachments.iter().take(MAX_ATTACHMENTS) {
			contents.push(self.attachment(linked, &room, &user, part).await?);
		}
		if attachments.len() > MAX_ATTACHMENTS {
			let more = attachments.len() - MAX_ATTACHMENTS;
			contents.push(notice(format!("[{more} more attachments not bridged]")));
		}
		let mut events = Vec::new();
		for (index, content) in contents.into_iter().enumerate() {
			// Stable transaction ids make a retried email idempotent on the homeserver.
			let txn = format!("mmb-{}-{index}", digest(&[account, &meta.id]));
			let ts = dated(post, received);
			events.push(self.matrix.send(&room, &user, &txn, content, ts).await?);
		}
		self.state.add_email(&Record {
			account,
			email_id: &meta.id,
			room_id: &room,
			fingerprint: fingerprint(meta).as_deref(),
			received_at: received,
			outgoing,
			posted_ms: now_ms(),
			headers: &headers,
			events: &events,
		})
	}

	async fn placeholder(&mut self, account: &str, meta: &Email, received: i64, post: Post) -> Result<()> {
		let room = self.room(account, &meta.thread_id, "", post).await.context(Setup)?;
		let txn = format!("mmb-x-{}", digest(&[account, &meta.id]));
		let body = notice("An email in this thread could not be bridged. Read it in a mail client.");
		let event = self
			.matrix
			.send(&room, &self.matrix.bot(), &txn, body, dated(post, received))
			.await?;
		// Counts as received with no sender, so a reply cannot silently go to an older email instead.
		self.state.add_email(&Record {
			account,
			email_id: &meta.id,
			room_id: &room,
			fingerprint: fingerprint(meta).as_deref(),
			received_at: received,
			outgoing: false,
			posted_ms: now_ms(),
			headers: &Headers::default(),
			events: &[event],
		})
	}

	async fn flush_notices(&self) -> Result<()> {
		for (event_id, room, text) in self.state.pending_notices()? {
			let txn = format!("mmb-n-{}", digest(&[&event_id, &text]));
			match self
				.matrix
				.send(&room, &self.matrix.bot(), &txn, notice(text), None)
				.await
			{
				Ok(_) => {}
				Err(e @ MatrixError::Transient(_)) => return Err(e.into()),
				Err(e) => tracing::error!(room, error = %e, "cannot post notice"),
			}
			self.state.clear_notice(&event_id)?;
		}
		Ok(())
	}

	async fn send_next(&mut self) -> Result<()> {
		let Some(send) = self.state.next_queued()? else {
			return Ok(());
		};
		let state = self.state.clone();
		let fail = |reason: &str| state.finish(&send.event_id, SendState::Failed, &format!("Not sent: {reason}"));
		if now_ms() - send.ts_ms > SEND_TTL_MS {
			return fail("it waited more than 10 minutes. Write it again if it should still go.");
		}
		let Some(account) = self.accounts.iter().find(|a| a.address == send.account).cloned() else {
			return fail("this mail account is no longer configured.");
		};
		// Everything up to `submit` only reads, so a failure here leaves the reply queued.
		let ready = async {
			let linked = self.link(&account).await?;
			let boxes = linked.session.mailboxes().await?;
			anyhow::Ok((linked, boxes))
		}
		.await;
		let (linked, boxes) = match ready {
			Ok(ready) => ready,
			// Retrying a refused login would get the bridge banned.
			Err(e) if matches!(e.downcast_ref(), Some(JmapError::Auth)) => {
				return fail("the mail server refused the login.");
			}
			Err(e) => return Err(e),
		};
		let (Some(drafts), Some(sent)) = (&boxes.drafts, &boxes.sent) else {
			return fail("the account has no Drafts or Sent folder.");
		};
		let Some(identity) = linked
			.identities
			.iter()
			.find(|i| i.email.eq_ignore_ascii_case(&account.address))
		else {
			return fail("the mail server has no sending identity for this address.");
		};
		let Some(target) = self.state.headers(&send.account, &send.target)? else {
			bail!("reply target is missing from the state database");
		};
		let to = match mail::recipients(&target, &linked.own, send.reply_all) {
			Ok(to) => to,
			Err(reason) => return fail(&reason),
		};
		let domain = account.address.rsplit('@').next().unwrap_or_default();
		let message_id = format!("mmb.{}@{domain}", digest(&[&account.address, &send.event_id]));
		let subject = mail::reply_subject(&target.subject);
		let references = mail::reply_references(&target);
		let reply = Reply {
			from_name: identity.name.as_deref().filter(|n| !n.contains('@')),
			from: &account.address,
			identity: &identity.id,
			to: &to.to,
			cc: &to.cc,
			subject: &subject,
			message_id: &message_id,
			in_reply_to: &target.message_id,
			references: &references,
			text: &send.body,
		};
		self.state.mark_dispatched(&send.event_id)?;
		match linked.session.submit(&reply, drafts, sent).await {
			Submission::NotSent(reason) => fail(&reason),
			Submission::Unknown(reason) => {
				tracing::warn!(account = %account.address, reason, "send result unknown");
				self.state.finish(&send.event_id, SendState::Unknown, UNKNOWN_NOTICE)
			}
			Submission::Sent { email_id, thread_id } => self.record_sent(&send, &reply, &email_id, &thread_id),
		}
	}

	fn record_sent(&self, send: &Outgoing, reply: &Reply<'_>, email_id: &str, thread_id: &str) -> Result<()> {
		let addresses = |all: &[String]| {
			all.iter()
				.map(|e| crate::jmap::Address {
					name: None,
					email: Some(e.clone()),
				})
				.collect::<Vec<_>>()
		};
		let headers = Headers {
			from: addresses(&[reply.from.to_owned()]),
			to: addresses(reply.to),
			cc: addresses(reply.cc),
			reply_to: Vec::new(),
			subject: reply.subject.to_owned(),
			message_id: vec![reply.message_id.to_owned()],
			references: reply.references.to_vec(),
		};
		let mut notice = format!("Sent to: {}", reply.to.join(", "));
		if !reply.cc.is_empty() {
			notice.push_str(&format!("\nCc: {}", reply.cc.join(", ")));
		}
		if !send.reply_all {
			notice.push_str("\n(sender only; start with !replyall to include others)");
		}
		let record = Record {
			account: &send.account,
			email_id,
			room_id: &send.room_id,
			fingerprint: None,
			received_at: now_ms() / 1000,
			outgoing: true,
			posted_ms: now_ms(),
			headers: &headers,
			events: std::slice::from_ref(&send.event_id),
		};
		self.state.finish_sent(&record, thread_id, &send.event_id, &notice)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_live_mail_from_others_joins_a_room() {
		assert!(may_join(Post::Live, Verdict::Received, false));
		assert!(!may_join(Post::History, Verdict::Received, false));
		assert!(!may_join(Post::Live, Verdict::Sent, false));
		assert!(!may_join(Post::Live, Verdict::Received, true));
	}

	fn email(mailboxes: &[&str], keywords: &[&str]) -> Email {
		let set = |all: &[&str]| {
			all.iter()
				.map(|k| ((*k).to_owned(), json!(true)))
				.collect::<serde_json::Map<_, _>>()
		};
		serde_json::from_value(json!({
			"id": "a", "threadId": "t", "receivedAt": "2026-01-01T00:00:00Z", "size": 1,
			"mailboxIds": set(mailboxes), "keywords": set(keywords),
		}))
		.unwrap()
	}

	#[test]
	fn eligibility() {
		let boxes = Mailboxes {
			inbox: "in".into(),
			sent: Some("sent".into()),
			drafts: Some("dr".into()),
			excluded: vec!["junk".into(), "trash".into(), "dr".into()],
			archive: vec!["archive".into()],
		};
		let v = |m: &[&str], k: &[&str], bridged| verdict(&email(m, k), &boxes, bridged);
		assert_eq!(v(&["in"], &[], false), Verdict::Received);
		assert_eq!(v(&["sent"], &[], true), Verdict::Sent);
		assert_eq!(v(&["sent"], &[], false), Verdict::Skip);
		for (m, k) in [
			(&["junk"][..], &[][..]),
			(&["trash"], &[]),
			(&["dr"], &[]),
			(&["in", "trash"], &[]),
			(&["in"], &["$draft"]),
			(&["in"], &["$junk"]),
			(&["archive"], &[]),
		] {
			assert_eq!(v(m, k, true), Verdict::Skip, "{m:?} {k:?}");
		}
	}

	#[test]
	fn attachment_metadata_is_sanitised() {
		let part = |name: &str, kind: &str| Part {
			part_id: None,
			blob_id: None,
			kind: Some(kind.into()),
			name: Some(name.into()),
			size: 0,
		};
		assert_eq!(file_name(&part("../a\n\u{202E}b", "x")), ".._a b");
		assert_eq!(mime(&part("a", "image/png")), "image/png");
		for bad in ["text/html; charset=x", "a/b\r\nx: y", "nonsense", "/x"] {
			assert_eq!(mime(&part("a", bad)), "application/octet-stream", "{bad:?}");
		}
	}

	#[test]
	fn dates() {
		assert_eq!(unix("1970-01-01T00:01:00Z").unwrap(), 60);
		assert_eq!(utc_date(60).unwrap(), "1970-01-01T00:01:00Z");
		assert!(unix("yesterday").is_err());
	}
}
