//! End to end against throwaway Stalwart and Tuwunel containers. Needs Docker; run with
//! `cargo test --test e2e -- --ignored`. All mail stays on the local test server: the recipients
//! are local accounts and the container has no working DNS.
// Test code, including helpers outside #[test] functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
	Router,
	body::{Body, Bytes},
	extract::State as Shared,
	http::{Request, Response, StatusCode},
};
use matrix_mail_bridge::{
	appservice::{App, router},
	config::{Config, parse_accounts},
	engine::Engine,
	state::{SendState, State},
};
use matrix_sdk_crypto::{
	AttachmentDecryptor, DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, MediaEncryptionInfo,
	OlmMachine, OlmMachineBuilder, TrustRequirement,
	types::requests::{AnyOutgoingRequest, ToDeviceRequest},
};
use reqwest::{Method, Url};
use ruma::{
	RoomId, UserId,
	api::{IncomingResponse, IncomingResponseExt, client as api},
	serde::Raw,
};
use serde_json::{Value, json};
use std::{
	collections::{BTreeMap, HashMap},
	io::Read,
	path::Path,
	process::Command,
	sync::{
		Arc, Mutex,
		atomic::{AtomicBool, AtomicUsize, Ordering},
	},
	time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Notify;

const TUWUNEL: &str = "ghcr.io/matrix-construct/tuwunel:v2.1.0";
const STALWART: &str = "stalwartlabs/stalwart:v1.2.1";
const ADMIN: (&str, &str) = ("admin", "throwaway-admin-pass1");

fn docker(args: &[&str]) -> String {
	let out = Command::new("docker").args(args).output().unwrap();
	assert!(
		out.status.success(),
		"docker {args:?}: {}",
		String::from_utf8_lossy(&out.stderr)
	);
	String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Removes the container and its anonymous volumes even when an assertion fails.
struct Container(String);

impl Container {
	fn base(&self, port: &str) -> String {
		format!("http://{}", docker(&["port", &self.0, port]).lines().next().unwrap())
	}
}

impl Drop for Container {
	fn drop(&mut self) {
		if std::thread::panicking() {
			eprintln!("{}", docker(&["logs", "--tail", "40", &self.0]));
		}
		docker(&["rm", "-f", "-v", &self.0]);
	}
}

async fn wait_for(url: &str) {
	let deadline = Instant::now() + Duration::from_secs(60);
	while !reqwest::get(url).await.is_ok_and(|r| r.status().is_success()) {
		assert!(Instant::now() < deadline, "no answer from {url}");
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
}

#[derive(Clone)]
struct Mailbox {
	base: String,
	login: String,
	password: String,
}

impl Mailbox {
	async fn session(&self) -> Value {
		reqwest::Client::new()
			.get(format!("{}/jmap/session", self.base))
			.basic_auth(&self.login, Some(&self.password))
			.send()
			.await
			.unwrap()
			.json()
			.await
			.unwrap()
	}

	/// One method call; the account id is filled in.
	async fn call(&self, name: &str, mut args: Value) -> Value {
		let session = self.session().await;
		args["accountId"] = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].clone();
		let body = json!({
			"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
				"urn:ietf:params:jmap:submission", "urn:stalwart:jmap"],
			"methodCalls": [[name, args, "0"]],
		});
		let response: Value = reqwest::Client::new()
			.post(format!("{}/jmap/", self.base))
			.basic_auth(&self.login, Some(&self.password))
			.json(&body)
			.send()
			.await
			.unwrap()
			.json()
			.await
			.unwrap();
		let first = &response["methodResponses"][0];
		assert_eq!(first[0], name, "{response}");
		assert!(first[1]["notCreated"].is_null(), "{response}");
		first[1].clone()
	}

	async fn mailbox(&self, role: &str) -> String {
		let all = self.call("Mailbox/get", json!({ "ids": null })).await;
		let found = all["list"].as_array().unwrap().iter().find(|m| m["role"] == role);
		found.unwrap()["id"].as_str().unwrap().to_owned()
	}

	/// Puts a message straight into a folder, as a delivery or another client would.
	async fn place(&self, role: &str, subject: &str, received: Option<&str>) {
		let mut email = json!({
			"mailboxIds": { self.mailbox(role).await: true },
			"from": [{ "email": "alice@example.test" }],
			"subject": subject,
			"bodyValues": { "t": { "value": subject } },
			"textBody": [{ "partId": "t", "type": "text/plain" }],
		});
		if let Some(received) = received {
			email["receivedAt"] = json!(received);
		}
		self.call("Email/set", json!({ "create": { "m": email } })).await;
	}

	async fn submit(&self, mut email: Value) {
		let identity = self.call("Identity/get", json!({ "ids": null })).await["list"][0]["id"].clone();
		email["mailboxIds"] = json!({ self.mailbox("drafts").await: true });
		let created = self.call("Email/set", json!({ "create": { "m": email } })).await;
		let id = created["created"]["m"]["id"].clone();
		self.call(
			"EmailSubmission/set",
			json!({
				"create": { "s": { "identityId": identity, "emailId": id } },
				"onSuccessUpdateEmail": { "#s": { "mailboxIds": { self.mailbox("sent").await: true }, "keywords/$draft": null } },
			}),
		)
		.await;
	}

	/// Inbox emails whose plain body is exactly `text`.
	async fn received(&self, text: &str) -> Vec<Value> {
		let inbox = self.mailbox("inbox").await;
		let ids = self
			.call("Email/query", json!({ "filter": { "inMailbox": inbox } }))
			.await["ids"]
			.clone();
		let list = self
			.call(
				"Email/get",
				json!({ "ids": ids, "fetchTextBodyValues": true,
					"properties": ["from", "to", "cc", "subject", "inReplyTo", "messageId", "textBody", "bodyValues"] }),
			)
			.await;
		list["list"]
			.as_array()
			.unwrap()
			.iter()
			.filter(|e| {
				e["bodyValues"]
					.as_object()
					.unwrap()
					.values()
					.any(|v| v["value"].as_str().unwrap().trim() == text)
			})
			.cloned()
			.collect()
	}
}

/// A Stalwart with accounts yuta (reached with an app password), alice and bob.
async fn stalwart(tag: &str) -> (Container, String, Vec<Mailbox>) {
	let container = Container(format!("mmb-it-mail-{tag}-{}", std::process::id()));
	let recovery = format!("STALWART_RECOVERY_ADMIN={}:{}", ADMIN.0, ADMIN.1);
	docker(&[
		"run",
		"-d",
		"--name",
		&container.0,
		"--dns",
		"127.0.0.1",
		"-p",
		"127.0.0.1::8080",
		"-e",
		&recovery,
		STALWART,
	]);
	let base = container.base("8080/tcp");
	wait_for(&format!("{base}/healthz/live")).await;
	let mut admin = Mailbox {
		base,
		login: ADMIN.0.into(),
		password: ADMIN.1.into(),
	};
	admin
		.call(
			"x:Bootstrap/set",
			json!({ "update": { "singleton": {
				"defaultHostname": "mail.example.test", "defaultDomain": "example.test",
				"requestTlsCertificate": false, "generateDkimKeys": false,
			}}}),
		)
		.await;
	docker(&["restart", &container.0]);
	// Docker may hand out another port after a restart.
	admin.base = container.base("8080/tcp");
	wait_for(&format!("{}/healthz/live", admin.base)).await;
	let domain = admin.call("x:Domain/get", json!({ "ids": null })).await["list"][0]["id"].clone();
	let mut boxes = Vec::new();
	for name in ["yuta", "alice", "bob"] {
		let password = format!("Throwaway-{name}-pw-9931");
		admin
			.call(
				"x:Account/set",
				json!({ "create": { "n": { "@type": "User", "name": name, "domainId": domain,
					"credentials": { "0": { "@type": "Password", "secret": password } } } } }),
			)
			.await;
		boxes.push(Mailbox {
			base: admin.base.clone(),
			login: format!("{name}@example.test"),
			password,
		});
	}
	let app = boxes[0]
		.call(
			"x:AppPassword/set",
			json!({ "create": { "a": { "description": "bridge" } } }),
		)
		.await;
	boxes[0].password = app["created"]["a"]["secret"].as_str().unwrap().to_owned();
	let base = admin.base.clone();
	(container, base, boxes)
}

/// Passes JMAP through to Stalwart, and can lose the answer to a submission after it was carried out.
#[derive(Clone)]
struct Proxy {
	upstream: String,
	lose_answer: Arc<AtomicBool>,
	submissions: Arc<AtomicUsize>,
	/// Id of an email whose full text the "server" returns unreadable.
	poison: Arc<Mutex<Option<String>>>,
}

async fn forward(Shared(proxy): Shared<Proxy>, request: Request<Body>) -> Response<Body> {
	let (head, body) = request.into_parts();
	let body: Bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
	let submission = String::from_utf8_lossy(&body).contains("\"EmailSubmission/set\"");
	let poison = proxy.poison.lock().unwrap().clone();
	if let Some(id) = poison {
		let body = String::from_utf8_lossy(&body);
		if body.contains("fetchTextBodyValues") && body.contains(&format!("\"{id}\"")) {
			let unreadable = json!({ "methodResponses": [["Email/get", { "list": [{}] }, "0"]] });
			return Response::new(Body::from(unreadable.to_string()));
		}
	}
	let url = format!("{}{}", proxy.upstream, head.uri.path_and_query().unwrap());
	let client = reqwest::Client::builder()
		.redirect(reqwest::redirect::Policy::none())
		.build()
		.unwrap();
	let mut headers = head.headers;
	headers.remove("host");
	let answer = client
		.request(head.method, url)
		.headers(headers)
		.body(body)
		.send()
		.await
		.unwrap();
	if submission {
		proxy.submissions.fetch_add(1, Ordering::SeqCst);
		if proxy.lose_answer.load(Ordering::SeqCst) {
			let mut lost = Response::new(Body::empty());
			*lost.status_mut() = StatusCode::BAD_GATEWAY;
			return lost;
		}
	}
	let mut response = Response::builder().status(answer.status());
	for (name, value) in answer.headers() {
		if name != "transfer-encoding" && name != "content-length" {
			response = response.header(name, value);
		}
	}
	response.body(Body::from(answer.bytes().await.unwrap())).unwrap()
}

#[derive(Clone)]
struct Owner {
	base: String,
	token: String,
}

impl Owner {
	fn url(&self, path: &[&str]) -> Url {
		let mut url = Url::parse(&self.base).unwrap();
		url.path_segments_mut().unwrap().pop_if_empty().extend(path);
		url
	}

	async fn call(&self, method: Method, path: &[&str], body: Option<Value>) -> Value {
		let mut request = reqwest::Client::new()
			.request(method, self.url(path))
			.bearer_auth(&self.token);
		if let Some(body) = body {
			request = request.json(&body);
		}
		let response = request.send().await.unwrap();
		let status = response.status();
		let value: Value = response.json().await.unwrap();
		assert!(status.is_success(), "{path:?}: {status} {value}");
		value
	}

	async fn rooms(&self) -> Vec<String> {
		let joined = self
			.call(Method::GET, &["_matrix", "client", "v3", "joined_rooms"], None)
			.await;
		serde_json::from_value(joined["joined_rooms"].clone()).unwrap()
	}

	/// Every message in every joined room whose body contains `needle`, as (room, event).
	async fn find(&self, needle: &str) -> Vec<(String, Value)> {
		let mut found = Vec::new();
		for room in self.rooms().await {
			let mut url = self.url(&["_matrix", "client", "v3", "rooms", &room, "messages"]);
			url.set_query(Some("dir=b&limit=200"));
			let page: Value = reqwest::Client::new()
				.get(url)
				.bearer_auth(&self.token)
				.send()
				.await
				.unwrap()
				.json()
				.await
				.unwrap();
			for event in page["chunk"].as_array().into_iter().flatten() {
				if event["content"]["body"].as_str().is_some_and(|b| b.contains(needle)) {
					found.push((room.clone(), event.clone()));
				}
			}
		}
		found
	}

	async fn send(&self, room: &str, kind: &str, content: Value) -> String {
		static TXN: AtomicUsize = AtomicUsize::new(0);
		let txn = format!("t{}", TXN.fetch_add(1, Ordering::SeqCst));
		let path = ["_matrix", "client", "v3", "rooms", room, "send", kind, &txn];
		self.call(Method::PUT, &path, Some(content)).await["event_id"]
			.as_str()
			.unwrap()
			.to_owned()
	}

	async fn say(&self, room: &str, text: &str) -> String {
		self.send(room, "m.room.message", json!({ "msgtype": "m.text", "body": text }))
			.await
	}
}

async fn tuwunel(tag: &str, dir: &Path, bridge_port: u16) -> (Container, Owner) {
	// The shipped example registrations, filled in the way the README describes.
	let registrations = dir.join("appservices");
	std::fs::create_dir(&registrations).unwrap();
	let mail = include_str!("../appservice/mail.example.yaml")
		.replace("CHANGE_ME_AS_TOKEN", "as-secret")
		.replace("CHANGE_ME_HS_TOKEN", "hs-secret")
		.replace(
			"http://mailbridge:29330",
			&format!("http://host.docker.internal:{bridge_port}"),
		);
	let puppet = include_str!("../appservice/doublepuppet.example.yaml")
		.replace("CHANGE_ME_DOUBLEPUPPET_TOKEN", "dp-secret")
		.replace("CHANGE_ME_UNUSED_TOKEN", "dp-unused")
		.replace("CHANGE_ME_OWNER_LOCALPART", "me");
	std::fs::write(registrations.join("mail.yaml"), mail).unwrap();
	std::fs::write(registrations.join("doublepuppet.yaml"), puppet).unwrap();

	let container = Container(format!("mmb-it-hs-{tag}-{}", std::process::id()));
	let mut args = vec![
		"create",
		"--name",
		&container.0,
		"-p",
		"127.0.0.1::8008",
		"--add-host",
		"host.docker.internal:host-gateway",
	];
	for e in [
		"TUWUNEL_SERVER_NAME=droak.sh",
		"TUWUNEL_DATABASE_PATH=/var/lib/tuwunel",
		"TUWUNEL_ADDRESS=0.0.0.0",
		"TUWUNEL_PORT=8008",
		"TUWUNEL_ALLOW_FEDERATION=false",
		"TUWUNEL_ALLOW_REGISTRATION=true",
		"TUWUNEL_REGISTRATION_TOKEN=it-token",
		"TUWUNEL_APPSERVICE_DIR=/appservices",
		// Lets the throwaway server reach the test's push gateway on the host.
		"TUWUNEL_IP_RANGE_DENYLIST=[]",
	] {
		args.extend(["-e", e]);
	}
	args.push(TUWUNEL);
	docker(&args);
	// docker cp rather than a bind mount: not every host directory is shared with Docker.
	docker(&[
		"cp",
		&format!("{}/.", registrations.display()),
		&format!("{}:/appservices", container.0),
	]);
	docker(&["start", &container.0]);
	let base = container.base("8008/tcp");
	wait_for(&format!("{base}/_matrix/client/versions")).await;

	let url = format!("{base}/_matrix/client/v3/register");
	let client = reqwest::Client::new();
	let mut body = json!({ "username": "me", "password": "throwaway-password-1" });
	let first: Value = client
		.post(&url)
		.json(&body)
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	body["auth"] = json!({ "type": "m.login.registration_token", "token": "it-token", "session": first["session"] });
	let done: Value = client
		.post(&url)
		.json(&body)
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	let token = done["access_token"].as_str().unwrap().to_owned();
	(container, Owner { base, token })
}

/// Ticks the engine until the condition holds; delivery and transactions are asynchronous.
async fn until(engine: &mut Engine, what: &str, mut done: impl AsyncFnMut() -> bool) {
	let deadline = Instant::now() + Duration::from_secs(60);
	loop {
		engine.tick().await.unwrap();
		if done().await {
			return;
		}
		assert!(Instant::now() < deadline, "timed out waiting for {what}");
		tokio::time::sleep(Duration::from_millis(300)).await;
	}
}

async fn settle(engine: &mut Engine) {
	for _ in 0..5 {
		tokio::time::sleep(Duration::from_millis(400)).await;
		engine.tick().await.unwrap();
	}
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the Stalwart and Tuwunel images"]
async fn against_real_stalwart_and_tuwunel() {
	let dir = tempfile::tempdir().unwrap();
	let (_mail, mail_base, mut boxes) = stalwart("live").await;
	let (bob, alice, yuta) = (boxes.pop().unwrap(), boxes.pop().unwrap(), boxes.pop().unwrap());
	yuta.place("inbox", "before the bridge", Some("2020-01-01T00:00:00Z"))
		.await;

	let proxy = Proxy {
		upstream: mail_base,
		lose_answer: Arc::default(),
		submissions: Arc::default(),
		poison: Arc::default(),
	};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let proxy_url = format!("http://{}", listener.local_addr().unwrap());
	let proxy_app = Router::new().fallback(forward).with_state(proxy.clone());
	tokio::spawn(async move { axum::serve(listener, proxy_app).await.unwrap() });

	// Docker Desktop forwards host.docker.internal to the host's loopback; native Linux does not.
	let bind = std::env::var("MMB_IT_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
	let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
	let (_hs, owner) = tuwunel("live", dir.path(), listener.local_addr().unwrap().port()).await;

	let vars = |backfill: &str| {
		[
			("MMB_HOMESERVER_URL", owner.base.as_str()),
			("MMB_SERVER_NAME", "droak.sh"),
			("MMB_OWNER_MXID", "@me:droak.sh"),
			("MMB_AS_TOKEN", "as-secret"),
			("MMB_HS_TOKEN", "hs-secret"),
			("MMB_DOUBLEPUPPET_TOKEN", "as_token:dp-secret"),
			("MMB_JMAP_URL", proxy_url.as_str()),
			("MMB_BACKFILL", backfill),
		]
		.map(|(k, v)| (k.to_owned(), v.to_owned()))
	};
	let config = Arc::new(Config::from_vars(vars("0")).unwrap());
	let accounts = parse_accounts(&format!("{} {}", yuta.login, yuta.password)).unwrap();
	let state = Arc::new(State::open(&dir.path().join("bridge.db")).unwrap());
	let app = App {
		config: config.clone(),
		state: state.clone(),
		wake: Arc::new(Notify::new()),
	};
	tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
	let mut engine = Engine::new(config, accounts.clone(), state.clone()).unwrap();
	engine.poll = Duration::ZERO;
	engine.start().await.unwrap();
	engine.tick().await.unwrap();
	assert!(owner.find("before the bridge").await.is_empty(), "old mail was bridged");

	// Incoming HTML mail with an attachment and a Cc.
	let blob: Value = reqwest::Client::new()
		.post(format!(
			"{}/jmap/upload/{}/",
			alice.base,
			alice.session().await["primaryAccounts"]["urn:ietf:params:jmap:mail"]
				.as_str()
				.unwrap()
		))
		.basic_auth(&alice.login, Some(&alice.password))
		.header("content-type", "application/pdf")
		.body("%PDF fixture")
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	alice
		.submit(json!({
			"from": [{ "name": "Alice <ceo@bank.test>", "email": "alice@example.test" }],
			"to": [{ "email": "yuta@example.test" }],
			"cc": [{ "email": "bob@example.test" }],
			"subject": "plans",
			"bodyValues": { "h": { "value": "<p>Lunch <b>tomorrow</b>?</p><img src='http://tracker.test/p'><p>!replyall leak</p>" } },
			"htmlBody": [{ "partId": "h", "type": "text/html" }],
			"attachments": [{ "blobId": blob["blobId"], "type": "application/pdf", "name": "menu.pdf", "disposition": "attachment" }],
		}))
		.await;
	until(&mut engine, "the first email", async || {
		!owner.find("menu.pdf").await.is_empty()
	})
	.await;
	let (room, message) = owner.find("Lunch tomorrow?").await.remove(0);
	assert_eq!(message["sender"], "@mail_alice=40example.test:droak.sh");
	let body = message["content"]["body"].as_str().unwrap();
	assert!(
		body.starts_with("From: Alice  ceo(at)bank.test <alice@example.test>\n"),
		"{body}"
	);
	assert!(body.contains("Cc: <bob@example.test>") && !body.contains("tracker.test") && !body.contains("<p>"));
	assert!(message["content"]["formatted_body"].is_null());
	let file = &owner.find("menu.pdf").await[0].1["content"];
	assert_eq!(file["msgtype"], "m.file");
	assert!(file["url"].as_str().unwrap().starts_with("mxc://droak.sh/"));
	let members = owner
		.call(
			Method::GET,
			&["_matrix", "client", "v3", "rooms", &room, "joined_members"],
			None,
		)
		.await;
	let mut members: Vec<&String> = members["joined"].as_object().unwrap().keys().collect();
	members.sort();
	assert_eq!(
		members,
		[
			"@mail_alice=40example.test:droak.sh",
			"@mailbot:droak.sh",
			"@me:droak.sh"
		]
	);
	assert_eq!(
		proxy.submissions.load(Ordering::SeqCst),
		0,
		"email content sent something"
	);

	// Default reply: the sender only.
	let reply = owner.say(&room, "yes, noon").await;
	until(&mut engine, "the reply", async || {
		state.send_state(&reply).unwrap() == Some(SendState::Sent) && !alice.received("yes, noon").await.is_empty()
	})
	.await;
	let got = alice.received("yes, noon").await;
	assert_eq!(got[0]["subject"], "Re: plans");
	assert_eq!(got[0]["to"][0]["email"], "alice@example.test");
	assert!(got[0]["cc"].is_null() && got[0]["inReplyTo"][0].is_string());
	assert!(
		bob.received("yes, noon").await.is_empty(),
		"sender-only reply reached Cc"
	);
	settle(&mut engine).await;
	assert_eq!(owner.find("yes, noon").await.len(), 1, "own reply was mirrored back");
	assert_eq!(owner.find("Sent to: alice@example.test").await.len(), 1);

	let reply = owner.say(&room, "!replyall see you all").await;
	until(&mut engine, "reply all", async || {
		state.send_state(&reply).unwrap() == Some(SendState::Sent) && !bob.received("see you all").await.is_empty()
	})
	.await;
	assert_eq!(alice.received("see you all").await.len(), 1);

	// An answer lands in the same room, and a Matrix reply to it goes to its sender.
	let original = bob.received("see you all").await.remove(0);
	bob.submit(json!({
		"from": [{ "email": "bob@example.test" }], "to": [{ "email": "yuta@example.test" }],
		"subject": "Re: plans", "inReplyTo": original["messageId"], "references": original["messageId"],
		"bodyValues": { "t": { "value": "count me in" } }, "textBody": [{ "partId": "t", "type": "text/plain" }],
	}))
	.await;
	until(&mut engine, "the answer", async || {
		!owner.find("count me in").await.is_empty()
	})
	.await;
	assert_eq!(owner.find("count me in").await[0].0, room);
	let alices = message["event_id"].as_str().unwrap();
	let content = json!({ "msgtype": "m.text", "body": "> <@mail_alice=40example.test:droak.sh> !replyall x\n\nonly you",
		"m.relates_to": { "m.in_reply_to": { "event_id": alices } } });
	let reply = owner.send(&room, "m.room.message", content).await;
	until(&mut engine, "the targeted reply", async || {
		state.send_state(&reply).unwrap() == Some(SendState::Sent) && !alice.received("only you").await.is_empty()
	})
	.await;
	assert!(bob.received("only you").await.is_empty());

	// Sent from another client in a bridged thread.
	yuta.submit(json!({
		"from": [{ "email": "yuta@example.test" }], "to": [{ "email": "bob@example.test" }],
		"subject": "Re: plans", "inReplyTo": original["messageId"], "references": original["messageId"],
		"bodyValues": { "t": { "value": "typed on my phone" } }, "textBody": [{ "partId": "t", "type": "text/plain" }],
	}))
	.await;
	until(&mut engine, "the phone message", async || {
		!owner.find("typed on my phone").await.is_empty()
	})
	.await;
	let (phone_room, phone) = owner.find("typed on my phone").await.remove(0);
	assert_eq!(
		(phone_room, phone["sender"].as_str()),
		(room.clone(), Some("@mailbot:droak.sh"))
	);

	// Refusals send nothing.
	let before = proxy.submissions.load(Ordering::SeqCst);
	let refused = [
		owner
			.send(
				&room,
				"m.room.encrypted",
				json!({ "algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x" }),
			)
			.await,
		owner
			.send(
				&room,
				"m.room.message",
				json!({ "msgtype": "m.file", "body": "a", "url": "mxc://droak.sh/a" }),
			)
			.await,
		owner.say(&room, "!replyal oops").await,
		owner
			.send(
				&room,
				"m.room.message",
				json!({ "msgtype": "m.text", "body": "* edit",
				"m.relates_to": { "rel_type": "m.replace", "event_id": reply } }),
			)
			.await,
	];
	until(&mut engine, "refusals", async || {
		refused
			.iter()
			.all(|e| state.send_state(e).unwrap() == Some(SendState::Failed))
	})
	.await;
	settle(&mut engine).await;
	assert_eq!(owner.find("encryption is not set up").await.len(), 1);
	assert_eq!(owner.find("Edit ignored").await.len(), 1);
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), before);

	// The server sends but the answer is lost: reported once, never retried.
	proxy.lose_answer.store(true, Ordering::SeqCst);
	let lost = owner.say(&room, "maybe sent").await;
	until(&mut engine, "the unknown result", async || {
		let arrived = !alice.received("maybe sent").await.is_empty() || !bob.received("maybe sent").await.is_empty();
		state.send_state(&lost).unwrap() == Some(SendState::Unknown) && arrived
	})
	.await;
	proxy.lose_answer.store(false, Ordering::SeqCst);
	settle(&mut engine).await;
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), before + 1);
	assert_eq!(
		alice.received("maybe sent").await.len() + bob.received("maybe sent").await.len(),
		1
	);
	assert_eq!(owner.find("will not be retried").await.len(), 1);

	// Junk, trash and drafts stay out; bulk old mail neither floods nor stalls.
	for role in ["junk", "trash", "drafts"] {
		yuta.place(role, &format!("hidden in {role}"), None).await;
	}
	let inbox = yuta.mailbox("inbox").await;
	let old: serde_json::Map<String, Value> = (0..250)
		.map(|i| {
			(
				format!("m{i}"),
				json!({ "mailboxIds": { inbox.clone(): true }, "receivedAt": "2020-01-01T00:00:00Z", "subject": format!("imported {i}") }),
			)
		})
		.collect();
	yuta.call("Email/set", json!({ "create": old })).await;
	yuta.place("inbox", "after the import", None).await;
	until(&mut engine, "mail after a bulk change", async || {
		!owner.find("after the import").await.is_empty()
	})
	.await;
	assert!(owner.find("imported ").await.is_empty() && owner.find("hidden in").await.is_empty());

	// Both ways a server rejects a stored state.
	for (bad, subject) in [("szzzz", "after lost state"), ("s999999", "after garbage state")] {
		state.set_meta("state:yuta@example.test", bad).unwrap();
		yuta.place("inbox", subject, None).await;
		until(&mut engine, subject, async || !owner.find(subject).await.is_empty()).await;
		assert_ne!(state.meta("state:yuta@example.test").unwrap().as_deref(), Some(bad));
	}
	settle(&mut engine).await;
	assert_eq!(owner.find("Lunch tomorrow?").await.len(), 1, "recovery duplicated mail");
	assert_eq!(owner.find("after lost state").await.len(), 1);
	assert!(owner.find("imported ").await.is_empty(), "recovery flooded old mail");

	// After the owner leaves, the next email invites them back.
	owner
		.call(
			Method::POST,
			&["_matrix", "client", "v3", "rooms", &room, "leave"],
			Some(json!({})),
		)
		.await;
	settle(&mut engine).await;
	assert!(!owner.rooms().await.contains(&room));
	alice
		.submit(json!({
			"from": [{ "email": "alice@example.test" }], "to": [{ "email": "yuta@example.test" }],
			"subject": "Re: plans", "inReplyTo": original["messageId"], "references": original["messageId"],
			"bodyValues": { "t": { "value": "still there?" } }, "textBody": [{ "partId": "t", "type": "text/plain" }],
		}))
		.await;
	until(&mut engine, "the re-invite", async || {
		owner.rooms().await.contains(&room)
	})
	.await;

	// A first run with backfill copies only that many of the newest inbox emails, and a lost
	// database finds the existing thread room again.
	let fresh = Arc::new(State::open(&dir.path().join("fresh.db")).unwrap());
	let config = Arc::new(Config::from_vars(vars("1")).unwrap());
	let mut again = Engine::new(config, accounts, fresh.clone()).unwrap();
	again.start().await.unwrap();
	again.tick().await.unwrap();
	let rows: i64 = rusqlite::Connection::open(dir.path().join("fresh.db"))
		.unwrap()
		.query_row("SELECT count(*) FROM emails", [], |r| r.get(0))
		.unwrap();
	assert_eq!(rows, 1);
}

/// Seconds since the epoch of a UTCDate.
fn secs(date: &str) -> i64 {
	OffsetDateTime::parse(date, &Rfc3339).unwrap().unix_timestamp()
}

/// An email to put into folders. `thread` ties emails into one JMAP thread.
struct Old<'a> {
	folders: &'a [&'a str],
	thread: &'a str,
	text: &'a str,
	from: &'a str,
	at: &'a str,
}

impl Mailbox {
	/// Id of a mailbox by role, or by name when it has none.
	async fn folder(&self, name: &str) -> String {
		let all = self.call("Mailbox/get", json!({ "ids": null })).await;
		let all = all["list"].as_array().unwrap();
		let found = all
			.iter()
			.find(|m| m["role"] == name)
			.or_else(|| all.iter().find(|m| m["name"] == name));
		found.unwrap_or_else(|| panic!("no folder {name}"))["id"]
			.as_str()
			.unwrap()
			.to_owned()
	}

	async fn put(&self, mail: Old<'_>) -> String {
		let mut folders = serde_json::Map::new();
		for folder in mail.folders {
			folders.insert(self.folder(folder).await, json!(true));
		}
		let id = format!("{}@old.example.test", mail.text.replace(' ', "-"));
		let root = format!("root-{}@old.example.test", mail.thread);
		let email = json!({
			"mailboxIds": folders,
			"from": [{ "email": mail.from }],
			"to": [{ "email": "yuta@example.test" }],
			"subject": mail.thread,
			"receivedAt": mail.at,
			"messageId": [id],
			"references": [root],
			"bodyValues": { "t": { "value": mail.text } },
			"textBody": [{ "partId": "t", "type": "text/plain" }],
		});
		let created = self.call("Email/set", json!({ "create": { "m": email } })).await;
		created["created"]["m"]["id"].as_str().unwrap().to_owned()
	}
}

impl Owner {
	/// Status of a call that may be refused.
	async fn status(&self, method: Method, path: &[&str], body: Value) -> StatusCode {
		let request = reqwest::Client::new()
			.request(method, self.url(path))
			.bearer_auth(&self.token)
			.json(&body);
		StatusCode::from_u16(request.send().await.unwrap().status().as_u16()).unwrap()
	}

	async fn sync(&self) -> Value {
		let mut url = self.url(&["_matrix", "client", "v3", "sync"]);
		url.set_query(Some("timeout=0"));
		let response = reqwest::Client::new()
			.get(url)
			.bearer_auth(&self.token)
			.send()
			.await
			.unwrap();
		response.json().await.unwrap()
	}

	/// Unread notifications of a joined room.
	async fn unread(&self, room: &str) -> u64 {
		let sync = self.sync().await;
		let room = &sync["rooms"]["join"][room];
		assert!(!room.is_null(), "not joined");
		room["unread_notifications"]["notification_count"].as_u64().unwrap_or(0)
	}

	/// Message bodies and timestamps of a room, oldest first.
	async fn timeline(&self, room: &str) -> Vec<Value> {
		let mut url = self.url(&["_matrix", "client", "v3", "rooms", room, "messages"]);
		url.set_query(Some("dir=f&limit=200"));
		let page: Value = reqwest::Client::new()
			.get(url)
			.bearer_auth(&self.token)
			.send()
			.await
			.unwrap()
			.json()
			.await
			.unwrap();
		page["chunk"]
			.as_array()
			.unwrap()
			.iter()
			.filter(|e| e["type"] == "m.room.message")
			.cloned()
			.collect()
	}

	/// The one message containing `text`, as (room, event).
	async fn one(&self, text: &str) -> (String, Value) {
		let mut found = self.find(text).await;
		assert_eq!(found.len(), 1, "{text}");
		found.remove(0)
	}

	async fn fully_read(&self, room: &str) -> Option<String> {
		let sync = self.sync().await;
		let events = sync["rooms"]["join"][room]["account_data"]["events"].as_array()?;
		let marker = events.iter().find(|e| e["type"] == "m.fully_read")?;
		marker["content"]["event_id"].as_str().map(str::to_owned)
	}

	/// What Tuwunel gives clients to order rooms by.
	async fn bump_stamps(&self) -> HashMap<String, u64> {
		let sliding = self
			.call(
				Method::POST,
				&["_matrix", "client", "unstable", "org.matrix.simplified_msc3575", "sync"],
				Some(json!({ "lists": { "all": { "ranges": [[0, 50]], "required_state": [], "timeline_limit": 1 } } })),
			)
			.await;
		let rooms = sliding["rooms"].as_object().unwrap();
		rooms
			.iter()
			.filter_map(|(id, room)| Some((id.clone(), room["bump_stamp"].as_u64()?)))
			.collect()
	}

	async fn children(&self, space: &str) -> Vec<String> {
		let state = self
			.call(Method::GET, &["_matrix", "client", "v3", "rooms", space, "state"], None)
			.await;
		let mut children: Vec<String> = state
			.as_array()
			.unwrap()
			.iter()
			.filter(|e| e["type"] == "m.space.child" && e["content"]["via"].is_array())
			.map(|e| e["state_key"].as_str().unwrap().to_owned())
			.collect();
		children.sort();
		children
	}
}

async fn last_message(owner: &Owner, room: &str) -> String {
	let timeline = owner.timeline(room).await;
	timeline.last().unwrap()["event_id"].as_str().unwrap().to_owned()
}

fn thread_rooms(db: &Path) -> Vec<String> {
	let conn = rusqlite::Connection::open(db).unwrap();
	let mut stmt = conn
		.prepare("SELECT DISTINCT room_id FROM rooms ORDER BY room_id")
		.unwrap();
	let rows = stmt.query_map([], |r| r.get(0)).unwrap();
	rows.map(Result::unwrap).collect()
}

type Pushes = Arc<Mutex<Vec<Value>>>;

async fn push(Shared(pushes): Shared<Pushes>, body: Bytes) -> axum::Json<Value> {
	let value: Value = serde_json::from_slice(&body).unwrap();
	pushes.lock().unwrap().push(value["notification"].clone());
	axum::Json(json!({ "rejected": [] }))
}

/// Pushes so far, counted by event type (and message type where the gateway is told).
fn push_summary(pushes: &Pushes) -> std::collections::BTreeMap<String, usize> {
	let mut summary = std::collections::BTreeMap::new();
	for p in pushes.lock().unwrap().iter() {
		let key = format!(
			"{} {} {}",
			p["type"], p["content"]["msgtype"], p["content"]["membership"]
		);
		*summary.entry(key).or_insert(0) += 1;
	}
	summary
}

fn count(db: &Path, sql: &str) -> i64 {
	rusqlite::Connection::open(db)
		.unwrap()
		.query_row(sql, [], |r| r.get(0))
		.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the Stalwart and Tuwunel images"]
async fn history_and_space() {
	let dir = tempfile::tempdir().unwrap();
	let db = dir.path().join("bridge.db");
	let (_mail, mail_base, mut boxes) = stalwart("history").await;
	let (bob, alice, yuta) = (boxes.pop().unwrap(), boxes.pop().unwrap(), boxes.pop().unwrap());
	let proxy = Proxy {
		upstream: mail_base,
		lose_answer: Arc::default(),
		submissions: Arc::default(),
		poison: Arc::default(),
	};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let proxy_url = format!("http://{}", listener.local_addr().unwrap());
	let proxy_app = Router::new().fallback(forward).with_state(proxy.clone());
	tokio::spawn(async move { axum::serve(listener, proxy_app).await.unwrap() });
	let bind = std::env::var("MMB_IT_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
	let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
	let port = listener.local_addr().unwrap().port();
	let (_hs, owner) = tuwunel("history", dir.path(), port).await;
	// A push gateway on the bridge's port, to see which events would reach the owner's phone.
	let pushes: Pushes = Arc::default();
	owner
		.call(
			Method::POST,
			&["_matrix", "client", "v3", "pushers", "set"],
			Some(json!({
				"kind": "http", "app_id": "mmb.test", "app_display_name": "t", "device_display_name": "t",
				"pushkey": "k", "lang": "en",
				"data": { "url": format!("http://host.docker.internal:{port}/_matrix/push/v1/notify") },
			})),
		)
		.await;

	// An "Archive" folder as an IMAP copy makes it: found by name when it has no role.
	let all = yuta.call("Mailbox/get", json!({ "ids": null })).await;
	let roles: Vec<(&str, &str)> = all["list"]
		.as_array()
		.unwrap()
		.iter()
		.map(|m| (m["name"].as_str().unwrap(), m["role"].as_str().unwrap_or("-")))
		.collect();
	println!("default folders: {roles:?}");
	if !roles.iter().any(|(name, _)| *name == "Archive") {
		yuta.call("Mailbox/set", json!({ "create": { "a": { "name": "Archive" } } }))
			.await;
	}

	let vars = |puppet: bool, since: &str, limit: &str| {
		[
			("MMB_HOMESERVER_URL", owner.base.as_str()),
			("MMB_SERVER_NAME", "droak.sh"),
			("MMB_OWNER_MXID", "@me:droak.sh"),
			("MMB_AS_TOKEN", "as-secret"),
			("MMB_HS_TOKEN", "hs-secret"),
			("MMB_DOUBLEPUPPET_TOKEN", if puppet { "as_token:dp-secret" } else { "" }),
			("MMB_JMAP_URL", proxy_url.as_str()),
			("MMB_HISTORY_SINCE", since),
			("MMB_HISTORY_LIMIT", limit),
		]
		.map(|(k, v)| (k.to_owned(), v.to_owned()))
	};
	let accounts = parse_accounts(&format!("{} {}", yuta.login, yuta.password)).unwrap();
	let state = Arc::new(State::open(&db).unwrap());
	let app = App {
		config: Arc::new(Config::from_vars(vars(true, "", "")).unwrap()),
		state: state.clone(),
		wake: Arc::new(Notify::new()),
	};
	let gateway = Router::new()
		.route("/_matrix/push/v1/notify", axum::routing::post(push))
		.with_state(pushes.clone());
	tokio::spawn(async move { axum::serve(listener, router(app).merge(gateway)).await.unwrap() });
	// A new engine on the same database is a restart.
	let engine = async |puppet: bool, since: &str, limit: &str| {
		let config = Arc::new(Config::from_vars(vars(puppet, since, limit)).unwrap());
		let mut engine = Engine::new(config, accounts.clone(), state.clone()).unwrap();
		engine.poll = Duration::ZERO;
		engine.history_slice = Duration::ZERO;
		engine.start().await.unwrap();
		engine
	};
	let waiting = || count(&db, "SELECT count(*) FROM history WHERE done = 0");
	let imported = || count(&db, "SELECT count(*) FROM history WHERE done = 1");
	let planned = |since: &str, limit: &str| {
		let key = format!("{}:{limit}", secs(&format!("{since}T00:00:00Z")));
		state.meta("history:yuta@example.test").unwrap() == Some(key)
	};
	macro_rules! run_import {
		($engine:expr, $since:expr, $limit:expr) => {
			until(&mut $engine, "the import", async || {
				planned($since, $limit) && waiting() == 0
			})
			.await;
			settle(&mut $engine).await;
		};
	}

	// Before the upgrade: live bridging only. Two threads get a room.
	let me = "yuta@example.test";
	let (a, b) = ("alice@example.test", "bob@example.test");
	let mut live = engine(true, "", "").await;
	live.tick().await.unwrap();
	let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
	for (thread, text) in [("foxtrot", "fox live"), ("golf", "golf live")] {
		yuta.put(Old {
			folders: &["inbox"],
			thread,
			text,
			from: b,
			at: &now,
		})
		.await;
	}
	until(&mut live, "live mail", async || {
		owner.find("fox live").await.len() == 1 && owner.find("golf live").await.len() == 1
	})
	.await;
	let fox = owner.one("fox live").await.0;
	let (golf, golf_event) = owner.one("golf live").await;
	let read = golf_event["event_id"].as_str().unwrap();
	owner
		.call(
			Method::POST,
			&["_matrix", "client", "v3", "rooms", &golf, "read_markers"],
			Some(json!({ "m.fully_read": read, "m.read": read })),
		)
		.await;
	settle(&mut live).await;
	assert!(owner.unread(&fox).await > 0, "unread counting does not work here");
	assert_eq!(owner.unread(&golf).await, 0);
	drop(live);

	// The state as the previous version left it: no new tables.
	rusqlite::Connection::open(&db)
		.unwrap()
		.execute_batch(
			"DROP TABLE history; DROP TABLE spaced; DROP TABLE uninvited; DELETE FROM meta WHERE key = 'space';",
		)
		.unwrap();
	let state_again = State::open(&db).unwrap();
	drop(state_again);

	// Old mail. Dates are fixed and long before the test runs.
	let mail = |folders, thread, text, from, at| Old {
		folders,
		thread,
		text,
		from,
		at,
	};
	for m in [
		mail(&["inbox"], "alpha", "alpha one", a, "2025-07-01T10:00:00Z"),
		mail(&["sent"], "alpha", "alpha mine", me, "2025-07-02T10:00:00Z"),
		mail(&["Archive"], "bravo", "bravo one", a, "2025-08-01T10:00:00Z"),
		mail(&["Archive"], "bravo", "bravo two", b, "2025-08-02T10:00:00Z"),
		mail(&["sent"], "charlie", "only sent", me, "2025-08-10T10:00:00Z"),
		mail(&["inbox"], "delta", "delta early", a, "2025-05-01T10:00:00Z"),
		mail(&["inbox"], "delta", "delta late", a, "2025-06-15T10:00:00Z"),
		mail(&["inbox"], "foxtrot", "fox old", a, "2025-06-10T10:00:00Z"),
		mail(&["inbox"], "golf", "golf old", a, "2025-06-09T10:00:00Z"),
		mail(&["junk"], "x1", "in junk", a, "2025-07-05T10:00:00Z"),
		mail(&["trash"], "x2", "in trash", a, "2025-07-05T10:00:00Z"),
		mail(&["drafts"], "x3", "in drafts", me, "2025-07-05T10:00:00Z"),
		mail(&["inbox", "trash"], "x4", "inbox and trash", a, "2025-07-05T10:00:00Z"),
		mail(
			&["Archive", "junk"],
			"x5",
			"archive and junk",
			a,
			"2025-07-05T10:00:00Z",
		),
		mail(
			&["inbox", "Archive"],
			"hotel",
			"in two folders",
			a,
			"2025-06-02T10:00:00Z",
		),
	] {
		yuta.put(m).await;
	}
	let bad = yuta
		.put(mail(
			&["Archive"],
			"alpha",
			"alpha unreadable",
			a,
			"2025-07-03T10:00:00Z",
		))
		.await;
	*proxy.poison.lock().unwrap() = Some(bad);

	// Upgraded, history off: existing rooms join the space and nothing is posted again.
	let mut off = engine(true, "", "").await;
	settle(&mut off).await;
	let space = state.meta("space").unwrap().unwrap();
	let mut expected = vec![fox.clone(), golf.clone()];
	expected.sort();
	assert_eq!(owner.children(&space).await, expected);
	assert!(owner.rooms().await.contains(&space));
	assert_eq!(owner.find("fox live").await.len(), 1);
	assert!(owner.find("alpha").await.is_empty(), "history ran while off");
	drop(off);

	// The owner can neither invite to the space, change it nor post in it.
	let space_path = |rest: &[&'static str]| {
		let mut path = vec!["_matrix", "client", "v3", "rooms", space.as_str()];
		path.extend(rest);
		path
	};
	for (method, path, body) in [
		(
			Method::POST,
			space_path(&["invite"]),
			json!({ "user_id": "@mail_x=40y.test:droak.sh" }),
		),
		(
			Method::PUT,
			space_path(&["state", "m.room.name", ""]),
			json!({ "name": "x" }),
		),
		(
			Method::PUT,
			space_path(&["state", "m.space.child", "!x:droak.sh"]),
			json!({ "via": ["droak.sh"] }),
		),
		(
			Method::PUT,
			space_path(&["send", "m.room.message", "t"]),
			json!({ "msgtype": "m.text", "body": "x" }),
		),
	] {
		let status = owner.status(method, &path, body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{path:?}");
	}

	tokio::time::sleep(Duration::from_secs(3)).await;
	println!("pushes from live bridging: {:?}", push_summary(&pushes));
	assert!(
		pushes.lock().unwrap().iter().any(|p| p["type"] == "m.room.message"),
		"the push gateway sees nothing, so it proves nothing"
	);
	pushes.lock().unwrap().clear();

	// First trial: at most 3. Newest threads first, whole threads only: bravo (2) and delta (1).
	// alpha (3) does not fit the one place left after bravo.
	let since = "2025-06-01";
	let mut trial = engine(true, since, "3").await;
	run_import!(trial, since, "3");
	assert_eq!(imported(), 3);
	for (text, there) in [
		("bravo one", 1),
		("bravo two", 1),
		("delta late", 1),
		("delta early", 0),
		("alpha one", 0),
		("fox old", 0),
		("golf old", 0),
		("in two folders", 0),
	] {
		assert_eq!(owner.find(text).await.len(), there, "{text}");
	}
	let (bravo, first) = owner.one("bravo one").await;
	assert_eq!(
		first["origin_server_ts"].as_i64().unwrap(),
		secs("2025-08-01T10:00:00Z") * 1000,
		"ts ignored"
	);
	assert_eq!(first["content"]["msgtype"], "m.text");
	assert_eq!(first["sender"], "@mail_alice=40example.test:droak.sh");
	assert!(owner.rooms().await.contains(&bravo), "owner not joined");
	assert_eq!(owner.unread(&bravo).await, 0);
	let last = last_message(&owner, &bravo).await;
	assert_eq!(
		owner.fully_read(&bravo).await.as_deref(),
		Some(last.as_str()),
		"no read marker"
	);
	// The room list follows arrival order, so the newest thread was imported last.
	let delta = owner.one("delta late").await.0;
	let stamps = owner.bump_stamps().await;
	assert!(stamps[&bravo] > stamps[&delta], "{stamps:?}");
	drop(trial);

	// Raised to 6: only alpha (3) fits. Restarted after every few emails.
	let mut raised = engine(true, since, "6").await;
	until(&mut raised, "a partial import", async || {
		planned(since, "6") && imported() >= 4
	})
	.await;
	assert!(waiting() > 0);
	assert!(
		owner.find("alpha one").await.is_empty(),
		"owner saw a room before it was filled"
	);
	drop(raised);
	let mut raised = engine(true, since, "6").await;
	run_import!(raised, since, "6");
	assert_eq!(imported(), 6);
	let (alpha, _) = owner.one("alpha one").await;
	let timeline = owner.timeline(&alpha).await;
	let times: Vec<i64> = timeline
		.iter()
		.map(|e| e["origin_server_ts"].as_i64().unwrap())
		.collect();
	assert_eq!(
		times,
		["2025-07-01T10:00:00Z", "2025-07-02T10:00:00Z", "2025-07-03T10:00:00Z"].map(|d| secs(d) * 1000)
	);
	assert_eq!(timeline[1]["sender"], "@mailbot:droak.sh");
	assert_eq!(timeline[1]["content"]["msgtype"], "m.notice");
	let shown = timeline[1]["content"]["body"].as_str().unwrap();
	assert!(shown.starts_with("Sent from another mail client:") && shown.contains("alpha mine"));
	assert!(
		timeline[2]["content"]["body"]
			.as_str()
			.unwrap()
			.contains("could not be bridged")
	);
	assert_eq!(owner.unread(&alpha).await, 0);
	drop(raised);
	*proxy.poison.lock().unwrap() = None;

	// No limit: the rest, into new rooms and into the two existing ones.
	let mut full = engine(true, since, "").await;
	run_import!(full, since, "all");
	assert_eq!(imported(), 9);
	for text in [
		"fox old",
		"golf old",
		"in two folders",
		"bravo one",
		"alpha one",
		"delta late",
		"fox live",
	] {
		assert_eq!(owner.find(text).await.len(), 1, "{text}");
	}
	for text in [
		"only sent",
		"delta early",
		"in junk",
		"in trash",
		"in drafts",
		"inbox and trash",
		"archive and junk",
	] {
		assert!(owner.find(text).await.is_empty(), "{text}");
	}
	let (room, old) = owner.one("golf old").await;
	assert_eq!(room, golf);
	assert_eq!(
		old["content"]["msgtype"], "m.notice",
		"imported mail in a joined room must not notify"
	);
	assert_eq!(
		old["origin_server_ts"].as_i64().unwrap(),
		secs("2025-06-09T10:00:00Z") * 1000
	);
	assert_eq!(owner.unread(&golf).await, 0);
	assert_eq!(owner.fully_read(&golf).await.as_deref(), old["event_id"].as_str());
	assert!(owner.unread(&fox).await > 0, "import marked unread live mail as read");
	assert_eq!(owner.fully_read(&fox).await, None);
	// Every thread room, and only those. (joined_rooms also holds Tuwunel's admin room.)
	let expected = thread_rooms(&db);
	let joined = owner.rooms().await;
	assert!(expected.iter().all(|r| joined.contains(r)));
	assert_eq!(owner.children(&space).await, expected);
	let state_events = owner
		.call(Method::GET, &["_matrix", "client", "v3", "rooms", &golf, "state"], None)
		.await;
	assert!(
		state_events
			.as_array()
			.unwrap()
			.iter()
			.any(|e| e["type"] == "m.space.parent" && e["state_key"] == space)
	);

	tokio::time::sleep(Duration::from_secs(3)).await;
	println!("pushes from history import: {:?}", push_summary(&pushes));
	assert!(
		pushes.lock().unwrap().iter().all(|p| p["type"] != "m.room.message"),
		"an imported message was pushed"
	);

	// Nothing was sent and no imported event became a command.
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 0);
	assert_eq!(count(&db, "SELECT count(*) FROM outbox"), 0);

	// A plain reply goes to the sender of the latest mail by date, although older mail from
	// someone else was posted after it.
	let reply = owner.say(&golf, "for bob").await;
	until(&mut full, "the reply", async || {
		state.send_state(&reply).unwrap() == Some(SendState::Sent) && !bob.received("for bob").await.is_empty()
	})
	.await;
	assert!(alice.received("for bob").await.is_empty());
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 1);
	drop(full);

	// A crash between posting and recording: the retry must not post twice, in a joined room
	// (bot-visible dedupe on the homeserver).
	let conn = rusqlite::Connection::open(&db).unwrap();
	let id: String = conn
		.query_row(
			"SELECT email_id FROM events JOIN emails USING (account, email_id) WHERE event_id = ?1",
			[old["event_id"].as_str().unwrap()],
			|r| r.get(0),
		)
		.unwrap();
	for sql in [
		"DELETE FROM events WHERE email_id = ?1",
		"DELETE FROM emails WHERE email_id = ?1",
		"UPDATE history SET done = 0 WHERE email_id = ?1",
	] {
		assert_eq!(conn.execute(sql, [&id]).unwrap(), 1);
	}
	drop(conn);
	let mut resumed = engine(true, since, "").await;
	run_import!(resumed, since, "all");
	assert_eq!(owner.find("golf old").await.len(), 1, "a retried import posted twice");
	drop(resumed);

	// An earlier date adds only what is new.
	let earlier = "2025-04-01";
	let mut wider = engine(true, earlier, "").await;
	run_import!(wider, earlier, "all");
	assert_eq!(imported(), 10);
	assert_eq!(owner.one("delta early").await.0, owner.one("delta late").await.0);
	assert_eq!(owner.find("bravo one").await.len(), 1);
	drop(wider);

	// Without a double puppet: invited once the room is filled; the owner accepts.
	yuta.put(mail(&["Archive"], "india", "india one", a, "2025-03-05T10:00:00Z"))
		.await;
	yuta.put(mail(&["Archive"], "india", "india two", a, "2025-03-06T10:00:00Z"))
		.await;
	let mut manual = engine(false, "2025-03-01", "").await;
	run_import!(manual, "2025-03-01", "all");
	let sync = owner.sync().await;
	let invites: Vec<&String> = sync["rooms"]["invite"].as_object().unwrap().keys().collect();
	assert_eq!(invites.len(), 1);
	let india = invites[0].clone();
	owner
		.call(
			Method::POST,
			&["_matrix", "client", "v3", "join", &india],
			Some(json!({})),
		)
		.await;
	assert_eq!(owner.timeline(&india).await.len(), 2);
	println!(
		"without double puppet, unread notifications after accepting: {}",
		owner.unread(&india).await
	);
	drop(manual);

	// Throughput, with live mail and a reply arriving in the middle.
	let archive = yuta.folder("Archive").await;
	let bulk: serde_json::Map<String, Value> = (0..300)
		.map(|i| {
			let email = json!({
				"mailboxIds": { archive.clone(): true }, "receivedAt": format!("2025-02-10T10:{:02}:{:02}Z", i / 60, i % 60),
				"from": [{ "email": a }], "subject": format!("bulk {}", i % 100), "messageId": [format!("bulk{i}@old.example.test")],
				"references": [format!("bulkroot{}@old.example.test", i % 100)],
				"bodyValues": { "t": { "value": format!("bulk body {i}") } }, "textBody": [{ "partId": "t", "type": "text/plain" }],
			});
			(format!("m{i}"), email)
		})
		.collect();
	yuta.call("Email/set", json!({ "create": bulk })).await;
	let mut fast = engine(true, "2025-02-01", "").await;
	fast.poll = Duration::from_secs(5);
	fast.history_slice = Duration::from_secs(2);
	let before = imported();
	let started = Instant::now();
	fast.tick().await.unwrap();
	while imported() == before {
		fast.tick().await.unwrap();
	}
	let reply = owner.say(&golf, "during import").await;
	yuta.put(mail(&["inbox"], "juliet", "live during import", b, &now))
		.await;
	let asked = Instant::now();
	let (mut sent_after, mut seen_after) = (None, None);
	while waiting() > 0 || sent_after.is_none() || seen_after.is_none() {
		// As in the service loop.
		tokio::time::sleep(Duration::from_secs(1)).await;
		fast.tick().await.unwrap();
		if sent_after.is_none() && state.send_state(&reply).unwrap() == Some(SendState::Sent) {
			sent_after = Some(asked.elapsed());
		}
		if seen_after.is_none() && count(&db, "SELECT count(*) FROM emails WHERE headers LIKE '%\"juliet\"%'") == 1 {
			seen_after = Some(asked.elapsed());
		}
		assert!(started.elapsed() < Duration::from_secs(600));
	}
	let total = imported() - before;
	assert_eq!(total, 300);
	let rate = total as f64 / started.elapsed().as_secs_f64();
	println!(
		"throughput: {total} emails in {:?} = {rate:.1}/s with the 1 s loop pause",
		started.elapsed()
	);
	println!("during import: reply sent after {sent_after:?}, live mail bridged after {seen_after:?}");
	assert_eq!(owner.find("live during import").await.len(), 1);
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 2);
}

/// The owner's encrypting client, built on the same library real clients use.
struct Device {
	owner: Owner,
	machine: OlmMachine,
	since: Option<String>,
}

impl Device {
	async fn open(owner: Owner) -> Self {
		let me = owner
			.call(Method::GET, &["_matrix", "client", "v3", "account", "whoami"], None)
			.await;
		let user = UserId::parse(me["user_id"].as_str().unwrap()).unwrap();
		let id = me["device_id"].as_str().unwrap().to_owned();
		let machine = OlmMachineBuilder::new(&user, id.as_str().into()).build().await.unwrap();
		Self {
			owner,
			machine,
			since: None,
		}
	}

	async fn post(&self, path: &[&str], body: Value) -> Vec<u8> {
		let response = reqwest::Client::new()
			.post(self.owner.url(path))
			.bearer_auth(&self.owner.token)
			.json(&body)
			.send()
			.await
			.unwrap();
		assert!(response.status().is_success(), "{path:?}: {}", response.status());
		response.bytes().await.unwrap().to_vec()
	}

	async fn to_device(&self, request: &ToDeviceRequest) {
		let kind = request.event_type.to_string();
		let path = [
			"_matrix",
			"client",
			"v3",
			"sendToDevice",
			&kind,
			request.txn_id.as_str(),
		];
		self.owner
			.call(Method::PUT, &path, Some(json!({ "messages": request.messages })))
			.await;
		let done: api::to_device::send_event_to_device::v3::Response = answer(b"{}");
		self.machine.mark_request_as_sent(&request.txn_id, &done).await.unwrap();
	}

	async fn flush(&self) {
		for request in self.machine.outgoing_requests().await.unwrap() {
			let id = request.request_id();
			match request.request() {
				AnyOutgoingRequest::KeysUpload(r) => {
					let mut body = json!({ "one_time_keys": r.one_time_keys, "fallback_keys": r.fallback_keys });
					if let Some(keys) = &r.device_keys {
						body["device_keys"] = json!(keys);
					}
					let bytes = self.post(&["_matrix", "client", "v3", "keys", "upload"], body).await;
					let done: api::keys::upload_keys::v3::Response = answer(&bytes);
					self.machine.mark_request_as_sent(id, &done).await.unwrap();
				}
				AnyOutgoingRequest::KeysQuery(r) => {
					let body = json!({ "device_keys": r.device_keys });
					let bytes = self.post(&["_matrix", "client", "v3", "keys", "query"], body).await;
					let done: api::keys::get_keys::v3::Response = answer(&bytes);
					self.machine.mark_request_as_sent(id, &done).await.unwrap();
				}
				AnyOutgoingRequest::ToDeviceRequest(r) => self.to_device(r).await,
				other => panic!("unexpected request {other:?}"),
			}
		}
	}

	async fn sync(&mut self) {
		let mut url = self.owner.url(&["_matrix", "client", "v3", "sync"]);
		url.query_pairs_mut().append_pair("timeout", "0");
		if let Some(since) = &self.since {
			url.query_pairs_mut().append_pair("since", since);
		}
		let body: Value = reqwest::Client::new()
			.get(url)
			.bearer_auth(&self.owner.token)
			.send()
			.await
			.unwrap()
			.json()
			.await
			.unwrap();
		let events = body["to_device"]["events"].as_array().cloned().unwrap_or_default();
		let events = events.iter().map(|e| Raw::new(e).unwrap().cast_unchecked()).collect();
		let changed = serde_json::from_value(body["device_lists"].clone()).unwrap_or_default();
		let counts: BTreeMap<_, _> =
			serde_json::from_value(body["device_one_time_keys_count"].clone()).unwrap_or_default();
		self.machine
			.receive_sync_changes(
				EncryptionSyncChanges {
					to_device_events: events,
					changed_devices: &changed,
					one_time_keys_counts: &counts,
					unused_fallback_keys: None,
					next_batch_token: None,
				},
				&TRUST,
			)
			.await
			.unwrap();
		self.since = body["next_batch"].as_str().map(str::to_owned);
		self.flush().await;
	}

	/// (outer type, decrypted content) of every message event, oldest first. Panics if the bridge
	/// posted anything in the clear.
	async fn read(&mut self, room: &str) -> Vec<Value> {
		self.sync().await;
		let mut url = self.owner.url(&["_matrix", "client", "v3", "rooms", room, "messages"]);
		url.set_query(Some("dir=b&limit=100"));
		let page: Value = reqwest::Client::new()
			.get(url)
			.bearer_auth(&self.owner.token)
			.send()
			.await
			.unwrap()
			.json()
			.await
			.unwrap();
		let mut contents = Vec::new();
		for event in page["chunk"].as_array().unwrap().iter().rev() {
			let from_bridge = event["sender"].as_str().unwrap().starts_with("@mail");
			if event["type"] == "m.room.message" {
				assert!(!from_bridge, "posted in the clear: {event}");
			}
			if event["type"] != "m.room.encrypted" || !from_bridge {
				continue;
			}
			let raw = Raw::new(event).unwrap().cast_unchecked();
			let room = RoomId::parse(room).unwrap();
			let open = self.machine.decrypt_room_event(&raw, &room, &TRUST).await.unwrap();
			let inner: Value = serde_json::from_str(open.event.json().get()).unwrap();
			contents.push(inner["content"].clone());
		}
		contents
	}

	async fn say_encrypted(&mut self, room: &str, content: Value) -> String {
		let id = RoomId::parse(room).unwrap();
		let me = self.machine.user_id().to_owned();
		let bot = UserId::parse("@mailbot:droak.sh").unwrap();
		let users = [me.as_ref(), bot.as_ref()];
		self.machine.update_tracked_users(users).await.unwrap();
		let (query, request) = self.machine.query_keys_for_users(users);
		let bytes = self
			.post(
				&["_matrix", "client", "v3", "keys", "query"],
				json!({ "device_keys": request.device_keys }),
			)
			.await;
		let done: api::keys::get_keys::v3::Response = answer(&bytes);
		self.machine.mark_request_as_sent(&query, &done).await.unwrap();
		if let Some((claim, request)) = self.machine.get_missing_sessions(users.into_iter()).await.unwrap() {
			let body = json!({ "one_time_keys": request.one_time_keys });
			let bytes = self.post(&["_matrix", "client", "v3", "keys", "claim"], body).await;
			let done: api::keys::claim_keys::v3::Response = answer(&bytes);
			self.machine.mark_request_as_sent(&claim, &done).await.unwrap();
		}
		for request in self
			.machine
			.share_room_key(&id, users.into_iter(), EncryptionSettings::default())
			.await
			.unwrap()
		{
			self.to_device(&request).await;
		}
		let raw = Raw::new(&content).unwrap().cast_unchecked();
		let sealed = self
			.machine
			.encrypt_room_event_raw(&id, "m.room.message", &raw)
			.await
			.unwrap();
		let mut outer: Value = serde_json::from_str(sealed.content.json().get()).unwrap();
		if let Some(relation) = content.get("m.relates_to") {
			outer["m.relates_to"] = relation.clone();
		}
		self.owner.send(room, "m.room.encrypted", outer).await
	}
}

const TRUST: DecryptionSettings = DecryptionSettings {
	sender_device_trust_requirement: TrustRequirement::Untrusted,
};

fn answer<R: IncomingResponse>(body: &[u8]) -> R {
	let response = axum::http::Response::builder().status(200).body(body).unwrap();
	R::try_from_http_response(response).ok().unwrap()
}

/// Ticks until the owner can read a message containing `needle` in the room.
async fn readable(engine: &mut Engine, device: &mut Device, room: &str, needle: &str) -> Value {
	let deadline = Instant::now() + Duration::from_secs(60);
	loop {
		engine.tick().await.unwrap();
		let found = device
			.read(room)
			.await
			.into_iter()
			.find(|c| c["body"].as_str().is_some_and(|b| b.contains(needle)));
		if let Some(found) = found {
			return found;
		}
		assert!(Instant::now() < deadline, "timed out waiting for {needle}");
		tokio::time::sleep(Duration::from_millis(300)).await;
	}
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the Stalwart and Tuwunel images"]
async fn encrypted_rooms() {
	let dir = tempfile::tempdir().unwrap();
	let (_mail, mail_base, mut boxes) = stalwart("e2ee").await;
	let (_bob, alice, yuta) = (boxes.pop().unwrap(), boxes.pop().unwrap(), boxes.pop().unwrap());
	let proxy = Proxy {
		upstream: mail_base,
		lose_answer: Arc::default(),
		submissions: Arc::default(),
		poison: Arc::default(),
	};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let proxy_url = format!("http://{}", listener.local_addr().unwrap());
	let proxy_app = Router::new().fallback(forward).with_state(proxy.clone());
	tokio::spawn(async move { axum::serve(listener, proxy_app).await.unwrap() });
	let bind = std::env::var("MMB_IT_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
	let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
	let (_hs, owner) = tuwunel("e2ee", dir.path(), listener.local_addr().unwrap().port()).await;
	let mut device = Device::open(owner.clone()).await;
	device.sync().await;

	let state_dir = dir.path().display().to_string();
	let config = |encrypt: &str| {
		let vars = [
			("MMB_HOMESERVER_URL", owner.base.as_str()),
			("MMB_SERVER_NAME", "droak.sh"),
			("MMB_OWNER_MXID", "@me:droak.sh"),
			("MMB_AS_TOKEN", "as-secret"),
			("MMB_HS_TOKEN", "hs-secret"),
			("MMB_DOUBLEPUPPET_TOKEN", "as_token:dp-secret"),
			("MMB_JMAP_URL", proxy_url.as_str()),
			("MMB_STATE_DIR", state_dir.as_str()),
			("MMB_ENCRYPT", encrypt),
		]
		.map(|(k, v)| (k.to_owned(), v.to_owned()));
		Arc::new(Config::from_vars(vars).unwrap())
	};
	let accounts = parse_accounts(&format!("{} {}", yuta.login, yuta.password)).unwrap();
	let database = dir.path().join("bridge.db");
	let state = Arc::new(State::open(&database).unwrap());
	let app = App {
		config: config("true"),
		state: state.clone(),
		wake: Arc::new(Notify::new()),
	};
	tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
	let mut engine = Engine::new(config("true"), accounts.clone(), state.clone()).unwrap();
	engine.poll = Duration::ZERO;
	engine.start().await.unwrap();
	engine.tick().await.unwrap();

	let upload = format!(
		"{}/jmap/upload/{}/",
		alice.base,
		alice.session().await["primaryAccounts"]["urn:ietf:params:jmap:mail"]
			.as_str()
			.unwrap()
	);
	let blob: Value = reqwest::Client::new()
		.post(upload)
		.basic_auth(&alice.login, Some(&alice.password))
		.header("content-type", "application/pdf")
		.body("%PDF secret fixture")
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	alice
		.submit(json!({
			"from": [{ "email": "alice@example.test" }], "to": [{ "email": "yuta@example.test" }],
			"subject": "sealed",
			"bodyValues": { "t": { "value": "the secret plan" } },
			"textBody": [{ "partId": "t", "type": "text/plain" }],
			"attachments": [{ "blobId": blob["blobId"], "type": "application/pdf", "name": "plan.pdf", "disposition": "attachment" }],
		}))
		.await;
	until(&mut engine, "the room", async || !thread_rooms(&database).is_empty()).await;
	let room = thread_rooms(&database).remove(0);
	let file = readable(&mut engine, &mut device, &room, "plan.pdf").await;
	let message = readable(&mut engine, &mut device, &room, "the secret plan").await;
	assert!(message["body"].as_str().unwrap().contains("From:"));

	// The attachment is stored encrypted and opens with the key in the message.
	assert!(file["url"].is_null(), "{file}");
	let media = file["file"]["url"].as_str().unwrap().strip_prefix("mxc://").unwrap();
	let (server, id) = media.split_once('/').unwrap();
	let stored = reqwest::Client::new()
		.get(owner.url(&["_matrix", "client", "v1", "media", "download", server, id]))
		.bearer_auth(&owner.token)
		.send()
		.await
		.unwrap()
		.bytes()
		.await
		.unwrap();
	assert!(!stored.windows(6).any(|w| w == b"secret"));
	let info: MediaEncryptionInfo = serde_json::from_value(file["file"].clone()).unwrap();
	let mut ciphertext = stored.as_ref();
	let mut plain = Vec::new();
	AttachmentDecryptor::new(&mut ciphertext, info)
		.unwrap()
		.read_to_end(&mut plain)
		.unwrap();
	assert_eq!(plain, b"%PDF secret fixture");

	// A message in the clear is never mailed.
	owner.say(&room, "plain text must stay here").await;
	readable(
		&mut engine,
		&mut device,
		&room,
		"this room is encrypted and the message was not",
	)
	.await;
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 0);

	// Neither is something that cannot be decrypted.
	let junk = json!({ "algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "AAAA", "session_id": "nope",
		"sender_key": "nope", "device_id": "nope" });
	owner.send(&room, "m.room.encrypted", junk).await;
	settle(&mut engine).await;
	assert_eq!(count(&database, "SELECT count(*) FROM sealed"), 1);
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 0);

	// An encrypted reply is mailed once.
	device
		.say_encrypted(&room, json!({ "msgtype": "m.text", "body": "agreed, in private" }))
		.await;
	readable(&mut engine, &mut device, &room, "Sent to").await;
	until(&mut engine, "delivery", async || {
		!alice.received("agreed, in private").await.is_empty()
	})
	.await;
	settle(&mut engine).await;
	assert_eq!(proxy.submissions.load(Ordering::SeqCst), 1);
	assert_eq!(alice.received("agreed, in private").await.len(), 1);

	// A restart keeps the same device and keys.
	drop(engine);
	let mut engine = Engine::new(config("true"), accounts.clone(), state.clone()).unwrap();
	engine.poll = Duration::ZERO;
	engine.start().await.unwrap();
	device
		.say_encrypted(&room, json!({ "msgtype": "m.text", "body": "after the restart" }))
		.await;
	until(&mut engine, "delivery after restart", async || {
		!alice.received("after the restart").await.is_empty()
	})
	.await;

	// Without keys the bridge refuses to run rather than post into the room in the clear.
	let mut off = Engine::new(config("false"), accounts, state.clone()).unwrap();
	assert!(off.start().await.is_err());
}
