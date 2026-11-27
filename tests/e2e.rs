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
use reqwest::{Method, Url};
use serde_json::{Value, json};
use std::{
	path::Path,
	process::Command,
	sync::{
		Arc,
		atomic::{AtomicBool, AtomicUsize, Ordering},
	},
	time::{Duration, Instant},
};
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
async fn stalwart() -> (Container, String, Vec<Mailbox>) {
	let container = Container(format!("mmb-it-mail-{}", std::process::id()));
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
}

async fn forward(Shared(proxy): Shared<Proxy>, request: Request<Body>) -> Response<Body> {
	let (head, body) = request.into_parts();
	let body: Bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
	let submission = String::from_utf8_lossy(&body).contains("\"EmailSubmission/set\"");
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

async fn tuwunel(dir: &Path, bridge_port: u16) -> (Container, Owner) {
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

	let container = Container(format!("mmb-it-hs-{}", std::process::id()));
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
	let (_mail, mail_base, mut boxes) = stalwart().await;
	let (bob, alice, yuta) = (boxes.pop().unwrap(), boxes.pop().unwrap(), boxes.pop().unwrap());
	yuta.place("inbox", "before the bridge", Some("2020-01-01T00:00:00Z"))
		.await;

	let proxy = Proxy {
		upstream: mail_base,
		lose_answer: Arc::default(),
		submissions: Arc::default(),
	};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let proxy_url = format!("http://{}", listener.local_addr().unwrap());
	let proxy_app = Router::new().fallback(forward).with_state(proxy.clone());
	tokio::spawn(async move { axum::serve(listener, proxy_app).await.unwrap() });

	// Docker Desktop forwards host.docker.internal to the host's loopback; native Linux does not.
	let bind = std::env::var("MMB_IT_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
	let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
	let (_hs, owner) = tuwunel(dir.path(), listener.local_addr().unwrap().port()).await;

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
	assert_eq!(owner.find("encrypted messages cannot").await.len(), 1);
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
