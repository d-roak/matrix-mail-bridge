//! The endpoint the homeserver pushes to: who may call it, and whose messages become mail.
// Test code, including helpers outside #[test] functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use matrix_mail_bridge::{
	appservice::{App, router},
	config::Config,
	state::{SendState, State},
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use tokio::sync::Notify;

async fn serve() -> (String, Arc<State>) {
	let vars = [
		("MMB_HOMESERVER_URL", "http://hs:8008"),
		("MMB_SERVER_NAME", "droak.sh"),
		("MMB_OWNER_MXID", "@me:droak.sh"),
		("MMB_AS_TOKEN", "as-secret"),
		("MMB_HS_TOKEN", "hs-secret"),
		("MMB_JMAP_URL", "http://stalwart:8080"),
	]
	.map(|(k, v)| (k.to_owned(), v.to_owned()));
	let state = Arc::new(State::open(Path::new(":memory:")).unwrap());
	state.add_room("me@x.test", "t", "!room:droak.sh").unwrap();
	state.set_meta("space", "!space:droak.sh").unwrap();
	state.set_joined("!space:droak.sh", "@me:droak.sh").unwrap();
	let app = App {
		config: Arc::new(Config::from_vars(vars).unwrap()),
		state: state.clone(),
		wake: Arc::new(Notify::new()),
	};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let base = format!("http://{}", listener.local_addr().unwrap());
	tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
	(base, state)
}

fn message(event: &str, room: &str, sender: &str) -> Value {
	json!({ "type": "m.room.message", "room_id": room, "sender": sender, "event_id": event,
		"origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "!bad" } })
}

async fn push(base: &str, token: Option<&str>, events: Value) -> StatusCode {
	let mut request = Client::new()
		.put(format!("{base}/_matrix/app/v1/transactions/1"))
		.json(&json!({ "events": events }));
	if let Some(token) = token {
		request = request.bearer_auth(token);
	}
	request.send().await.unwrap().status()
}

#[tokio::test]
async fn only_the_homeserver_may_push() {
	let (base, state) = serve().await;
	let events = json!([message("$e", "!room:droak.sh", "@me:droak.sh")]);
	assert_eq!(push(&base, None, events.clone()).await, StatusCode::UNAUTHORIZED);
	for wrong in ["as-secret", "hs-secret2", ""] {
		let status = push(&base, Some(wrong), events.clone()).await;
		assert!(
			matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
			"{wrong:?}"
		);
	}
	assert_eq!(state.send_state("$e").unwrap(), None);
	assert_eq!(push(&base, Some("hs-secret"), events).await, StatusCode::OK);
	// A command typo: stored as refused, which shows the owner's event reached the queue.
	assert_eq!(state.send_state("$e").unwrap(), Some(SendState::Failed));
}

#[tokio::test]
async fn only_the_owner_in_a_thread_room_is_heard() {
	let (base, state) = serve().await;
	let events = json!([
		message("$other", "!room:droak.sh", "@someone:droak.sh"),
		message("$remote", "!room:droak.sh", "@me:evil.example"),
		message("$ghost", "!room:droak.sh", "@mail_a=40b.c:droak.sh"),
		message("$bot", "!room:droak.sh", "@mailbot:droak.sh"),
		message("$space", "!space:droak.sh", "@me:droak.sh"),
		message("$unknown", "!elsewhere:droak.sh", "@me:droak.sh"),
		{ "type": "m.room.member", "room_id": "!space:droak.sh", "sender": "@me:droak.sh", "event_id": "$left",
			"origin_server_ts": 1, "state_key": "@me:droak.sh", "content": { "membership": "leave" } },
	]);
	assert_eq!(push(&base, Some("hs-secret"), events).await, StatusCode::OK);
	for event in ["$other", "$remote", "$ghost", "$bot", "$space", "$unknown", "$left"] {
		assert_eq!(state.send_state(event).unwrap(), None, "{event}");
	}
	assert!(!state.is_joined("!space:droak.sh", "@me:droak.sh").unwrap());
}
