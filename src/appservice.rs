//! The endpoint the homeserver pushes events to. It only validates and queues; the worker acts.

use crate::{
	config::Config,
	state::{SealedEvent, State},
};
use axum::{
	Json, Router,
	extract::{DefaultBodyLimit, Request, State as Shared},
	http::{StatusCode, header::AUTHORIZATION},
	middleware::{self, Next},
	response::{IntoResponse, Response},
	routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Notify;

const REPLY_ALL: &str = "!replyall";

#[derive(Debug, Clone)]
pub struct App {
	pub config: Arc<Config>,
	pub state: Arc<State>,
	pub wake: Arc<Notify>,
}

/// What the owner asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Intake {
	Reply {
		text: String,
		reply_all: bool,
		/// Matrix event the owner replied to.
		in_reply_to: Option<String>,
	},
	/// Refused; the reason is posted in the room.
	Reject(String),
}

/// Matrix events are open-ended, so unknown keys are allowed here; types and actions are allowlisted below.
#[derive(Debug, Deserialize)]
struct Event {
	#[serde(rename = "type")]
	kind: String,
	room_id: String,
	sender: String,
	event_id: String,
	origin_server_ts: i64,
	#[serde(default)]
	content: Value,
	state_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Transaction {
	events: Vec<Value>,
}

fn reject(reason: &str) -> Option<Intake> {
	Some(Intake::Reject(reason.to_owned()))
}

/// Drops the legacy reply quote that some clients prepend, leaving what the owner typed.
/// The quote holds email text, so none of it may reach the command check or the outgoing mail.
fn strip_reply_fallback(body: &str) -> &str {
	if !body.starts_with("> <@") && !body.starts_with("> * <@") {
		return body;
	}
	let mut rest = body;
	while rest.starts_with('>') {
		rest = rest.split_once('\n').map_or("", |(_, after)| after);
	}
	rest.strip_prefix('\n').unwrap_or(rest)
}

/// `None` means nothing to do.
fn classify(content: &Value, kind: &str) -> Option<Intake> {
	match kind {
		"m.room.message" => {}
		"m.room.encrypted" => {
			return reject("Not sent: encryption is not set up for this room in the bridge.");
		}
		"m.room.redaction" => return reject("Deleting here does not delete or recall any email."),
		"m.reaction" => return reject("Reactions are not sent by email."),
		_ => return reject("Not sent: only text messages become email."),
	}
	// A redacted message arrives with empty content.
	if content.as_object().is_none_or(serde_json::Map::is_empty) {
		return None;
	}
	let mut in_reply_to = None;
	if let Some(relation) = content.get("m.relates_to") {
		match relation.get("rel_type").and_then(Value::as_str) {
			None => match relation["m.in_reply_to"]["event_id"].as_str() {
				Some(event) => in_reply_to = Some(event.to_owned()),
				None => return reject("Not sent: unsupported message relation."),
			},
			Some("m.replace") => return reject("Edit ignored: an email cannot be changed after it is written here."),
			Some(_) => return reject("Not sent: threads are not supported. Use a normal reply."),
		}
	}
	match content["msgtype"].as_str() {
		Some("m.text") => {}
		Some("m.file" | "m.image" | "m.audio" | "m.video") => {
			return reject("Not sent: attachments cannot be sent from Matrix. Use a mail client.");
		}
		_ => return reject("Not sent: only text messages become email."),
	}
	let Some(body) = content["body"].as_str() else {
		return reject("Not sent: the message has no text.");
	};
	let typed = if in_reply_to.is_some() {
		strip_reply_fallback(body)
	} else {
		body
	};
	let mut text = typed.trim();
	let mut reply_all = false;
	// A leading `!` is always a command, so a typo such as `!replyal` is refused and not mailed.
	if text.starts_with('!') {
		match text.strip_prefix(REPLY_ALL) {
			Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace) => {
				reply_all = true;
				text = rest.trim();
			}
			_ => {
				return reject(
					"Not sent: unknown command. The only command is !replyall; other messages must not start with !.",
				);
			}
		}
	}
	if text.is_empty() {
		return reject("Not sent: the message is empty.");
	}
	if text.contains('\0') {
		return reject("Not sent: the message contains a NUL character.");
	}
	Some(Intake::Reply {
		text: text.to_owned(),
		reply_all,
		in_reply_to,
	})
}

/// What a decrypted event asks for.
#[must_use]
pub fn classify_decrypted(kind: &str, content: &Value) -> Option<Intake> {
	// An encrypted event inside an encrypted one is nonsense.
	if kind == "m.room.encrypted" {
		return reject("Not sent: only text messages become email.");
	}
	classify(content, kind)
}

fn intake(app: &App, raw: Value) -> anyhow::Result<()> {
	let Ok(event) = serde_json::from_value::<Event>(raw.clone()) else {
		// Dropping one malformed event must not make the homeserver resend the whole batch forever.
		// The parse error is not logged: it can quote the message.
		tracing::warn!("ignoring malformed event");
		return Ok(());
	};
	if app.config.is_bridge_user(&event.sender) {
		return Ok(());
	}
	if let Some(target) = &event.state_key {
		// The owner leaving a room or the space means the next email has to invite them again.
		if event.kind == "m.room.member"
			&& *target == app.config.owner
			&& matches!(event.content["membership"].as_str(), Some("leave" | "ban"))
		{
			app.state.forget_joined(&event.room_id, target)?;
		}
		return Ok(());
	}
	// Only thread rooms take replies; the space is not one.
	let Some(account) = app.state.account_of_room(&event.room_id)? else {
		return Ok(());
	};
	// Nobody but the owner can make a mailbox send.
	if event.sender != app.config.owner {
		tracing::warn!(room = %event.room_id, sender = %event.sender, "refusing event from non-owner");
		return Ok(());
	}
	let empty = event.content.as_object().is_none_or(serde_json::Map::is_empty);
	let intake = if app.state.is_encrypted(&event.room_id)? {
		match event.kind.as_str() {
			// Redacted before it arrived.
			"m.room.encrypted" | "m.room.message" if empty => None,
			"m.room.encrypted" => {
				return app.state.seal(&SealedEvent {
					event_id: event.event_id,
					room_id: event.room_id,
					account,
					ts_ms: event.origin_server_ts,
					event: raw.to_string(),
				});
			}
			// Accepting plain text here would let anything that can post as the owner skip the keys.
			"m.room.message" => reject("Not sent: this room is encrypted and the message was not."),
			kind => classify(&event.content, kind),
		}
	} else {
		classify(&event.content, &event.kind)
	};
	if let Some(intake) = intake {
		app.state.enqueue(
			&event.event_id,
			&event.room_id,
			&account,
			event.origin_server_ts,
			&intake,
		)?;
	}
	Ok(())
}

fn error(status: StatusCode, errcode: &str) -> Response {
	(status, Json(json!({ "errcode": errcode }))).into_response()
}

async fn authorize(Shared(app): Shared<App>, request: Request, next: Next) -> Response {
	let token = request
		.headers()
		.get(AUTHORIZATION)
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.strip_prefix("Bearer "));
	match token {
		None => error(StatusCode::UNAUTHORIZED, "M_UNAUTHORIZED"),
		// Comparing digests keeps the comparison time independent of the secret.
		Some(t) if Sha256::digest(t) != Sha256::digest(app.config.hs_token.expose()) => {
			error(StatusCode::FORBIDDEN, "M_FORBIDDEN")
		}
		Some(_) => next.run(request).await,
	}
}

async fn transactions(Shared(app): Shared<App>, Json(transaction): Json<Transaction>) -> Response {
	for event in transaction.events {
		if let Err(e) = intake(&app, event) {
			tracing::error!(error = %format!("{e:#}"), "cannot store event");
			// The homeserver retries; event ids make that safe.
			return error(StatusCode::INTERNAL_SERVER_ERROR, "M_UNKNOWN");
		}
	}
	app.wake.notify_one();
	Json(json!({})).into_response()
}

pub fn router(app: App) -> Router {
	Router::new()
		.route("/_matrix/app/v1/transactions/{txn}", put(transactions))
		.route("/_matrix/app/v1/ping", post(|| async { Json(json!({})) }))
		.layer(DefaultBodyLimit::max(10 * 1024 * 1024))
		.route_layer(middleware::from_fn_with_state(app.clone(), authorize))
		.route("/health", get(|| async { "ok" }))
		// Includes user and alias queries: the bridge creates everything itself.
		.fallback(|| async { error(StatusCode::NOT_FOUND, "M_UNRECOGNIZED") })
		.with_state(app)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn message(content: Value) -> Option<Intake> {
		classify(&content, "m.room.message")
	}

	fn reply(text: &str, reply_all: bool, to: Option<&str>) -> Option<Intake> {
		Some(Intake::Reply {
			text: text.into(),
			reply_all,
			in_reply_to: to.map(str::to_owned),
		})
	}

	fn text(body: &str) -> Value {
		json!({"msgtype":"m.text","body":body})
	}

	#[test]
	fn sender_only_unless_asked() {
		assert_eq!(message(text("hi")), reply("hi", false, None));
		assert_eq!(message(text("!replyall hi")), reply("hi", true, None));
		assert_eq!(message(text("!replyall\nhi")), reply("hi", true, None));
		assert_eq!(message(text("see !replyall")), reply("see !replyall", false, None));
	}

	#[test]
	fn quoted_email_cannot_command() {
		let content = json!({"msgtype":"m.text","body":"> <@mail_a:b> !replyall\n> \n> !replyall leak\n\nthanks",
			"m.relates_to":{"m.in_reply_to":{"event_id":"$x"}}});
		assert_eq!(message(content), reply("thanks", false, Some("$x")));
		// A quote the owner typed is not a reply fallback.
		assert_eq!(
			message(text("> <@a:b> q\n\ntyped")),
			reply("> <@a:b> q\n\ntyped", false, None)
		);
	}

	#[test]
	fn rejects_everything_else() {
		for content in [
			text("!replyal hi"),
			text("!ReplyAll hi"),
			text("!replyallhi"),
			text("  !send"),
			text("!replyall"),
			text("  "),
			text("a\u{0}"),
			json!({"msgtype":"m.text"}),
			json!({"msgtype":"m.emote","body":"x"}),
			json!({"msgtype":"m.notice","body":"x"}),
			json!({"msgtype":"m.file","body":"x","url":"mxc://a/b"}),
			json!({"msgtype":"m.image","body":"x","url":"mxc://a/b"}),
			json!({"msgtype":"m.text","body":"x","m.relates_to":{"rel_type":"m.replace","event_id":"$a"}}),
			json!({"msgtype":"m.text","body":"x","m.relates_to":{"rel_type":"m.thread","event_id":"$a"}}),
			json!({"msgtype":"m.text","body":"x","m.relates_to":{}}),
		] {
			assert!(matches!(message(content.clone()), Some(Intake::Reject(_))), "{content}");
		}
		for kind in ["m.room.encrypted", "m.reaction", "m.sticker", "m.room.redaction"] {
			assert!(matches!(classify(&json!({}), kind), Some(Intake::Reject(_))), "{kind}");
		}
		assert_eq!(message(json!({})), None);
	}
}
