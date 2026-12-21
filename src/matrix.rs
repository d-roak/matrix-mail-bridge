//! The handful of client-server API calls the bridge needs, as an appservice.

use crate::{
	config::{BOT_LOCALPART, Config},
	crypto::{Crypto, encrypt_file},
};
use reqwest::{Method, RequestBuilder};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

#[derive(Debug)]
pub enum MatrixError {
	/// Network, 5xx, rate limit or bad token: retry later without losing the message.
	Transient(String),
	/// The homeserver refused this request.
	Refused { status: u16, errcode: String, path: String },
}

impl std::fmt::Display for MatrixError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Transient(e) => write!(f, "homeserver unavailable: {e}"),
			Self::Refused { status, errcode, path } => write!(f, "homeserver refused {path}: {status} {errcode}"),
		}
	}
}

impl std::error::Error for MatrixError {}

type Result<T> = std::result::Result<T, MatrixError>;

fn transient(e: reqwest::Error) -> MatrixError {
	MatrixError::Transient(e.without_url().to_string())
}

/// A failure on this side, such as the key store: nothing is lost, so try again.
fn local(e: anyhow::Error) -> MatrixError {
	MatrixError::Transient(format!("encryption: {e:#}"))
}

#[derive(Debug, Clone)]
pub struct Matrix {
	client: reqwest::Client,
	config: Config,
	/// Set when encryption is on.
	crypto: Option<Arc<Crypto>>,
}

impl Matrix {
	pub fn new(config: &Config) -> anyhow::Result<Self> {
		Ok(Self {
			client: reqwest::Client::builder()
				.timeout(Duration::from_secs(60))
				.no_proxy()
				.build()?,
			config: config.clone(),
			crypto: None,
		})
	}

	/// Builds a request acting as `user`: the owner through the double puppet, anyone else through the bridge.
	fn request(&self, method: Method, path: &[&str], user: &str) -> Result<RequestBuilder> {
		let mut url = self.config.homeserver.clone();
		url.path_segments_mut()
			.map_err(|()| MatrixError::Transient("homeserver URL cannot have a path".into()))?
			.pop_if_empty()
			.extend(path);
		let token = match &self.config.doublepuppet_token {
			Some(token) if user == self.config.owner => token,
			_ => &self.config.as_token,
		};
		Ok(self
			.client
			.request(method, url)
			.bearer_auth(token.expose())
			.query(&[("user_id", user)]))
	}

	async fn run(request: RequestBuilder) -> Result<reqwest::Response> {
		let response = request.send().await.map_err(transient)?;
		let status = response.status();
		if status.is_success() {
			return Ok(response);
		}
		if status.is_server_error() || matches!(status.as_u16(), 401 | 429) {
			return Err(MatrixError::Transient(format!("status {status}")));
		}
		let path = response.url().path().to_owned();
		let body: Value = response.json().await.unwrap_or(Value::Null);
		Err(MatrixError::Refused {
			status: status.as_u16(),
			errcode: body["errcode"].as_str().unwrap_or("no errcode").to_owned(),
			path,
		})
	}

	async fn string_field(request: RequestBuilder, key: &str) -> Result<String> {
		let value: Value = Self::run(request).await?.json().await.map_err(transient)?;
		value[key]
			.as_str()
			.map(str::to_owned)
			.ok_or_else(|| MatrixError::Transient(format!("response has no {key}")))
	}

	pub fn set_crypto(&mut self, crypto: Arc<Crypto>) {
		self.crypto = Some(crypto);
	}

	/// The keys, if this room is encrypted.
	fn keys_for(&self, room: &str) -> Result<Option<&Crypto>> {
		match &self.crypto {
			Some(crypto) if crypto.is_encrypted(room).map_err(local)? => Ok(Some(crypto)),
			_ => Ok(None),
		}
	}

	#[must_use]
	pub fn bot(&self) -> String {
		self.config.mxid(BOT_LOCALPART)
	}

	/// Fails unless the tokens may act as the users the bridge needs.
	pub async fn check_tokens(&self) -> anyhow::Result<()> {
		self.register(BOT_LOCALPART).await?;
		let mut users = vec![self.bot()];
		if self.config.doublepuppet_token.is_some() {
			users.push(self.config.owner.clone());
		}
		for user in users {
			let request = self.request(Method::GET, &["_matrix", "client", "v3", "account", "whoami"], &user)?;
			let actual = Self::string_field(request, "user_id").await?;
			anyhow::ensure!(
				actual == user,
				"token acts as {actual}, expected {user}: check the appservice registrations"
			);
		}
		Ok(())
	}

	pub async fn register(&self, localpart: &str) -> Result<()> {
		let request = self
			.request(Method::POST, &["_matrix", "client", "v3", "register"], &self.bot())?
			.json(&json!({ "type": "m.login.application_service", "username": localpart }));
		match Self::run(request).await {
			Ok(_) => Ok(()),
			Err(MatrixError::Refused { errcode, .. }) if errcode == "M_USER_IN_USE" => Ok(()),
			Err(e) => Err(e),
		}
	}

	pub async fn set_display_name(&self, user: &str, name: &str) -> Result<()> {
		let path = ["_matrix", "client", "v3", "profile", user, "displayname"];
		let request = self.request(Method::PUT, &path, user)?;
		Self::run(request.json(&json!({ "displayname": name }))).await?;
		Ok(())
	}

	/// Creates a thread room, or returns the one already holding its alias (crash between create and save).
	pub async fn create_room(&self, alias: &str, name: &str, topic: &str, invite_owner: bool) -> Result<String> {
		let invite: &[&String] = if invite_owner { &[&self.config.owner] } else { &[] };
		let initial_state = if self.crypto.is_some() {
			json!([{ "type": "m.room.encryption", "state_key": "", "content": { "algorithm": "m.megolm.v1.aes-sha2" } }])
		} else {
			json!([])
		};
		let room = self
			.create(
				alias,
				json!({
					"preset": "private_chat",
					"room_alias_name": alias,
					"name": name,
					"topic": topic,
					"invite": invite,
					// Only the bot may invite, so nobody else ends up reading the mail. The default level also
					// keeps the owner from enabling encryption by accident.
					"power_level_content_override": { "invite": 50 },
					"initial_state": initial_state,
				}),
			)
			.await?;
		if let Some(crypto) = &self.crypto {
			// Asked, not assumed: the alias may hold a room made before encryption was turned on.
			let path = [
				"_matrix",
				"client",
				"v3",
				"rooms",
				&room,
				"state",
				"m.room.encryption",
				"",
			];
			match Self::run(self.request(Method::GET, &path, &self.bot())?).await {
				Ok(_) => crypto.set_encrypted(&room).map_err(local)?,
				Err(MatrixError::Refused { status: 404, .. }) => {}
				Err(e) => return Err(e),
			}
		}
		Ok(room)
	}

	/// Creates the space, or returns the one already holding its alias. Only the bot can invite to it,
	/// change it or post in it.
	pub async fn create_space(&self, alias: &str) -> Result<String> {
		self.create(
			alias,
			json!({
				"preset": "private_chat",
				"creation_content": { "type": "m.space" },
				"room_alias_name": alias,
				"name": "Email",
				"topic": "Email threads",
				"power_level_content_override": {
					"events_default": 100, "state_default": 100,
					"invite": 100, "kick": 100, "ban": 100, "redact": 100,
				},
			}),
		)
		.await
	}

	async fn create(&self, alias: &str, body: Value) -> Result<String> {
		let bot = self.bot();
		let request = self.request(Method::POST, &["_matrix", "client", "v3", "createRoom"], &bot)?;
		match Self::string_field(request.json(&body), "room_id").await {
			Err(MatrixError::Refused { errcode, .. }) if errcode == "M_ROOM_IN_USE" => {
				let full = format!("#{alias}:{}", self.config.server_name);
				let path = ["_matrix", "client", "v3", "directory", "room", &full];
				Self::string_field(self.request(Method::GET, &path, &bot)?, "room_id").await
			}
			other => other,
		}
	}

	/// Sets a state event as the bot.
	pub async fn set_state(&self, room: &str, kind: &str, key: &str, content: Value) -> Result<()> {
		let path = ["_matrix", "client", "v3", "rooms", room, "state", kind, key];
		let request = self.request(Method::PUT, &path, &self.bot())?;
		Self::run(request.json(&content)).await?;
		Ok(())
	}

	/// True if the owner has notifications waiting in the room. Needs the double puppet.
	pub async fn has_unread(&self, room: &str) -> Result<bool> {
		let filter = json!({
			"room": { "rooms": [room], "timeline": { "limit": 1 }, "state": { "lazy_load_members": true } },
			"presence": { "types": [] },
		});
		let path = ["_matrix", "client", "v3", "sync"];
		let request = self.request(Method::GET, &path, &self.config.owner)?.query(&[
			("filter", filter.to_string().as_str()),
			("timeout", "0"),
			// Looking must not show the owner as online.
			("set_presence", "offline"),
		]);
		let value: Value = Self::run(request).await?.json().await.map_err(transient)?;
		let count = &value["rooms"]["join"][room]["unread_notifications"]["notification_count"];
		Ok(count.as_u64().is_some_and(|n| n > 0))
	}

	/// Moves the owner's read position to `event`. Needs the double puppet; posts nothing.
	pub async fn mark_read(&self, room: &str, event: &str) -> Result<()> {
		let path = ["_matrix", "client", "v3", "rooms", room, "read_markers"];
		let request = self.request(Method::POST, &path, &self.config.owner)?;
		let body = json!({ "m.fully_read": event, "m.read.private": event });
		Self::run(request.json(&body)).await?;
		Ok(())
	}

	pub async fn invite(&self, room: &str, user: &str) -> Result<()> {
		let path = ["_matrix", "client", "v3", "rooms", room, "invite"];
		let request = self.request(Method::POST, &path, &self.bot())?;
		match Self::run(request.json(&json!({ "user_id": user }))).await {
			// Already a member.
			Ok(_) | Err(MatrixError::Refused { status: 403, .. }) => Ok(()),
			Err(e) => Err(e),
		}
	}

	pub async fn join(&self, room: &str, user: &str) -> Result<()> {
		let path = ["_matrix", "client", "v3", "join", room];
		Self::run(self.request(Method::POST, &path, user)?.json(&json!({}))).await?;
		Ok(())
	}

	/// Sends `m.room.message`. A repeated `txn` is deduplicated by the homeserver. `ts` (milliseconds)
	/// dates the event in the past, which the appservice API allows.
	pub async fn send(&self, room: &str, user: &str, txn: &str, mut content: Value, ts: Option<i64>) -> Result<String> {
		// Text from email must never ping anyone, `@room` included.
		content["m.mentions"] = json!({});
		let kind = if let Some(crypto) = self.keys_for(room)? {
			content = crypto.encrypt(room, &content).await.map_err(local)?;
			"m.room.encrypted"
		} else {
			"m.room.message"
		};
		let path = ["_matrix", "client", "v3", "rooms", room, "send", kind, txn];
		let mut request = self.request(Method::PUT, &path, user)?.json(&content);
		if let Some(ts) = ts {
			request = request.query(&[("ts", ts)]);
		}
		Self::string_field(request, "event_id").await
	}

	/// Uploads an attachment for `room`. Returns the key and value that point a message at it:
	/// `url`, or `file` with the decryption key in an encrypted room.
	pub async fn attach(
		&self,
		room: &str,
		user: &str,
		name: &str,
		mime: &str,
		data: Vec<u8>,
	) -> Result<(&'static str, Value)> {
		if self.keys_for(room)?.is_none() {
			return Ok(("url", json!(self.upload(user, name, mime, data).await?)));
		}
		let (ciphertext, mut file) = encrypt_file(&data).map_err(local)?;
		// The name and type stay inside the encrypted message.
		let url = self
			.upload(user, "file", "application/octet-stream", ciphertext)
			.await?;
		file["url"] = json!(url);
		Ok(("file", file))
	}

	async fn upload(&self, user: &str, name: &str, mime: &str, data: Vec<u8>) -> Result<String> {
		let request = self
			.request(Method::POST, &["_matrix", "media", "v3", "upload"], user)?
			.query(&[("filename", name)])
			.header("content-type", mime)
			.body(data);
		Self::string_field(request, "content_uri").await
	}
}
