//! End-to-bridge encryption: the bot's Olm device, which encrypts everything the bridge posts in
//! encrypted rooms (for the bot and the ghosts alike) and decrypts what the owner writes there.
//! The keys live in the state directory, so this protects the homeserver's data, not this host.

use crate::{config::Config, state::State};
use anyhow::{Context, Result, bail, ensure};
use matrix_sdk_common::deserialized_responses::{VerificationLevel, VerificationState};
use matrix_sdk_crypto::{
	AttachmentEncryptor, CollectStrategy, DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, OlmMachine,
	OlmMachineBuilder, TrustRequirement,
	types::requests::{AnyOutgoingRequest, ToDeviceRequest},
};
use matrix_sdk_sqlite::SqliteCryptoStore;
use reqwest::{Method, Url};
use ruma::{
	OwnedUserId, RoomId, UserId,
	api::{IncomingResponse, IncomingResponseExt, client as api},
	events::room::history_visibility::HistoryVisibility,
	serde::Raw,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
	collections::BTreeMap,
	io::Read,
	path::{Path, PathBuf},
	sync::Arc,
	time::{Duration, Instant},
};
use tokio::sync::Mutex;

/// The owner's device list is fetched again before encrypting if it is older than this, in case
/// the homeserver did not report a new device through sync.
const DEVICE_REFRESH: Duration = Duration::from_secs(30);

/// Why a message from the owner could not be opened.
#[derive(Debug)]
pub enum Sealed {
	/// The key or the sending device is not known yet.
	Later(String),
	/// It will never be accepted.
	Never(&'static str),
}

pub struct Crypto {
	machine: OlmMachine,
	client: reqwest::Client,
	homeserver: Url,
	/// Access token of the bot's device.
	token: String,
	owner: OwnedUserId,
	state: Arc<State>,
	since_file: PathBuf,
	/// When the owner's devices were last fetched. Also serialises encryption.
	refreshed: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Crypto {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Crypto(<keys>)")
	}
}

fn parse<R: IncomingResponse>(body: &[u8]) -> Result<R> {
	let response = axum::http::Response::builder().status(200).body(body)?;
	R::try_from_http_response(response).map_err(|_| anyhow::anyhow!("unexpected answer to a key request"))
}

/// A file written next to the keys, so losing the keys also loses it.
fn read_file(path: &Path) -> Result<Option<String>> {
	match std::fs::read_to_string(path) {
		Ok(text) => Ok(Some(text.trim().to_owned()).filter(|t| !t.is_empty())),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
	}
}

fn write_file(path: &Path, text: &str) -> Result<()> {
	let temporary = path.with_extension("new");
	std::fs::write(&temporary, text)?;
	std::fs::rename(&temporary, path)?;
	Ok(())
}

/// Encrypts an attachment. Returns the ciphertext and the `file` object without its `url`.
pub fn encrypt_file(data: &[u8]) -> Result<(Vec<u8>, Value)> {
	let mut reader = data;
	let mut encryptor = AttachmentEncryptor::new(&mut reader);
	let mut ciphertext = Vec::with_capacity(data.len());
	encryptor.read_to_end(&mut ciphertext)?;
	let info = serde_json::to_value(encryptor.finish())?;
	Ok((ciphertext, info))
}

/// Whether a decrypted message may become mail, judged by where its key came from.
fn trust(state: &VerificationState) -> std::result::Result<(), Sealed> {
	match state {
		VerificationState::Verified
		| VerificationState::Unverified(VerificationLevel::UnverifiedIdentity | VerificationLevel::UnsignedDevice) => Ok(()),
		VerificationState::Unverified(VerificationLevel::None(_)) => {
			Err(Sealed::Later("sending device unknown".into()))
		}
		VerificationState::Unverified(VerificationLevel::MismatchedSender) => Err(Sealed::Never(
			"Not sent: the message was encrypted by someone else's device.",
		)),
		VerificationState::Unverified(VerificationLevel::VerificationViolation) => Err(Sealed::Never(
			"Not sent: the identity of the sending account changed after it was verified.",
		)),
	}
}

impl Crypto {
	/// Logs the bot's device in (once) and publishes its keys.
	pub async fn open(config: &Config, bot: &str, state: Arc<State>) -> Result<Self> {
		let directory = config.state_dir.join("crypto");
		std::fs::create_dir_all(&directory)?;
		let client = reqwest::Client::builder()
			.timeout(Duration::from_secs(60))
			.no_proxy()
			.build()?;
		let bot = UserId::parse(bot)?;
		let device_file = directory.join("device");
		let device = if let Some(saved) = read_file(&device_file)? {
			saved
		} else {
			let random = ruma::TransactionId::new().to_string();
			let device = format!("MMB{}", crate::digest(&[&random]).to_uppercase());
			write_file(&device_file, &device)?;
			device
		};
		let token_file = directory.join("token");
		let token = if let Some(saved) = read_file(&token_file)? {
			saved
		} else {
			let url = endpoint(&config.homeserver, &["_matrix", "client", "v3", "login"])?;
			let response = client
				.post(url)
				.bearer_auth(config.as_token.expose())
				.json(&json!({
					"type": "m.login.application_service",
					"identifier": { "type": "m.id.user", "user": bot },
					"device_id": device,
					"initial_device_display_name": "Mail bridge",
				}))
				.send()
				.await?;
			ensure!(
				response.status().is_success(),
				"bot login refused: {}",
				response.status()
			);
			let body: Value = response.json().await?;
			let token = body["access_token"].as_str().context("login without a token")?;
			ensure!(
				body["device_id"] == device.as_str(),
				"homeserver chose another device id"
			);
			write_file(&token_file, token)?;
			token.to_owned()
		};
		let store = SqliteCryptoStore::open(directory.join("store"), None).await?;
		let machine = OlmMachineBuilder::new(&bot, device.as_str().into())
			.with_crypto_store(store)
			.build()
			.await?;
		let crypto = Self {
			machine,
			client,
			homeserver: config.homeserver.clone(),
			token,
			owner: UserId::parse(&config.owner)?,
			state,
			since_file: directory.join("since"),
			refreshed: Mutex::new(None),
		};
		crypto.flush().await?;
		let signed = directory.join("cross-signed");
		if read_file(&signed)?.is_none() {
			// Clients trust a self-signed device more. Not required to send or receive.
			match crypto.cross_sign().await {
				Ok(()) => write_file(&signed, "yes")?,
				Err(e) => {
					tracing::warn!(error = %format!("{e:#}"), "cannot cross-sign the bot; will retry at next start")
				}
			}
		}
		Ok(crypto)
	}

	pub fn is_encrypted(&self, room: &str) -> Result<bool> {
		self.state.is_encrypted(room)
	}

	pub fn set_encrypted(&self, room: &str) -> Result<()> {
		self.state.set_encrypted(room)
	}

	async fn call(&self, method: Method, path: &[&str], body: Option<&Value>) -> Result<Vec<u8>> {
		let mut request = self
			.client
			.request(method, endpoint(&self.homeserver, path)?)
			.bearer_auth(&self.token);
		if let Some(body) = body {
			request = request.json(body);
		}
		let response = request.send().await.map_err(reqwest::Error::without_url)?;
		let status = response.status();
		ensure!(status.is_success(), "key request {} refused: {status}", path.join("/"));
		Ok(response.bytes().await.map_err(reqwest::Error::without_url)?.to_vec())
	}

	async fn send_to_device(&self, request: &ToDeviceRequest) -> Result<()> {
		let event_type = request.event_type.to_string();
		let path = [
			"_matrix",
			"client",
			"v3",
			"sendToDevice",
			&event_type,
			request.txn_id.as_str(),
		];
		let body = json!({ "messages": request.messages });
		let answer = self.call(Method::PUT, &path, Some(&body)).await?;
		let answer: api::to_device::send_event_to_device::v3::Response = parse(&answer)?;
		self.machine.mark_request_as_sent(&request.txn_id, &answer).await?;
		Ok(())
	}

	/// Sends whatever the key machinery has waiting.
	async fn flush(&self) -> Result<()> {
		for request in self.machine.outgoing_requests().await? {
			let id = request.request_id();
			match request.request() {
				AnyOutgoingRequest::KeysUpload(r) => {
					let body = json!({
						"device_keys": r.device_keys,
						"one_time_keys": r.one_time_keys,
						"fallback_keys": r.fallback_keys,
					});
					let body = without_nulls(body);
					let path = ["_matrix", "client", "v3", "keys", "upload"];
					let answer = self.call(Method::POST, &path, Some(&body)).await?;
					let answer: api::keys::upload_keys::v3::Response = parse(&answer)?;
					self.machine.mark_request_as_sent(id, &answer).await?;
				}
				AnyOutgoingRequest::KeysQuery(r) => self.query(id, &json!({ "device_keys": r.device_keys })).await?,
				AnyOutgoingRequest::KeysClaim(r) => {
					self.claim(id, &json!({ "one_time_keys": r.one_time_keys })).await?
				}
				AnyOutgoingRequest::ToDeviceRequest(r) => self.send_to_device(r).await?,
				AnyOutgoingRequest::SignatureUpload(r) => {
					let body = serde_json::to_value(&r.signed_keys)?;
					let path = ["_matrix", "client", "v3", "keys", "signatures", "upload"];
					let answer = self.call(Method::POST, &path, Some(&body)).await?;
					let answer: api::keys::upload_signatures::v3::Response = parse(&answer)?;
					self.machine.mark_request_as_sent(id, &answer).await?;
				}
				// Only interactive verification produces these, and the bot takes part in none.
				AnyOutgoingRequest::RoomMessage(_) => bail!("unexpected verification request"),
			}
		}
		Ok(())
	}

	async fn query(&self, id: &ruma::TransactionId, body: &Value) -> Result<()> {
		let path = ["_matrix", "client", "v3", "keys", "query"];
		let answer = self.call(Method::POST, &path, Some(body)).await?;
		let answer: api::keys::get_keys::v3::Response = parse(&answer)?;
		self.machine.mark_request_as_sent(id, &answer).await?;
		Ok(())
	}

	async fn claim(&self, id: &ruma::TransactionId, body: &Value) -> Result<()> {
		let path = ["_matrix", "client", "v3", "keys", "claim"];
		let answer = self.call(Method::POST, &path, Some(body)).await?;
		let answer: api::keys::claim_keys::v3::Response = parse(&answer)?;
		self.machine.mark_request_as_sent(id, &answer).await?;
		Ok(())
	}

	async fn cross_sign(&self) -> Result<()> {
		let requests = self.machine.bootstrap_cross_signing(false).await?;
		if let Some(upload) = requests.upload_keys_req {
			ensure!(
				matches!(upload.request(), AnyOutgoingRequest::KeysUpload(_)),
				"unexpected bootstrap request"
			);
			self.flush().await?;
		}
		let keys = requests.upload_signing_keys_req;
		let body = without_nulls(json!({
			"master_key": keys.master_key,
			"self_signing_key": keys.self_signing_key,
			"user_signing_key": keys.user_signing_key,
		}));
		let path = ["_matrix", "client", "v3", "keys", "device_signing", "upload"];
		self.call(Method::POST, &path, Some(&body)).await?;
		let signatures = serde_json::to_value(&requests.upload_signatures_req.signed_keys)?;
		let path = ["_matrix", "client", "v3", "keys", "signatures", "upload"];
		self.call(Method::POST, &path, Some(&signatures)).await?;
		Ok(())
	}

	/// Collects room keys and device changes sent to the bot.
	pub async fn sync(&self) -> Result<()> {
		let mut url = endpoint(&self.homeserver, &["_matrix", "client", "v3", "sync"])?;
		let filter = json!({
			"room": { "timeline": { "limit": 1 }, "state": { "lazy_load_members": true }, "ephemeral": { "types": [] } },
			"presence": { "types": [] },
		});
		url.query_pairs_mut()
			.append_pair("filter", &filter.to_string())
			.append_pair("timeout", "0")
			.append_pair("set_presence", "offline");
		if let Some(since) = read_file(&self.since_file)? {
			url.query_pairs_mut().append_pair("since", &since);
		}
		let response = self
			.client
			.get(url)
			.bearer_auth(&self.token)
			.send()
			.await
			.map_err(reqwest::Error::without_url)?;
		ensure!(
			response.status().is_success(),
			"key sync refused: {}",
			response.status()
		);
		let mut body: Value = response.json().await.map_err(reqwest::Error::without_url)?;
		let next = body["next_batch"]
			.as_str()
			.context("sync without next_batch")?
			.to_owned();
		let to_device: Vec<Raw<ruma::events::AnyToDeviceEvent>> = field(&mut body["to_device"]["events"])?;
		let changed: api::sync::sync_events::DeviceLists = field(&mut body["device_lists"])?;
		let counts: BTreeMap<ruma::OneTimeKeyAlgorithm, ruma::UInt> = field(&mut body["device_one_time_keys_count"])?;
		let fallback: Option<Vec<ruma::OneTimeKeyAlgorithm>> = field(&mut body["device_unused_fallback_key_types"])?;
		self.machine
			.receive_sync_changes(
				EncryptionSyncChanges {
					to_device_events: to_device,
					changed_devices: &changed,
					one_time_keys_counts: &counts,
					unused_fallback_keys: fallback.as_deref(),
					next_batch_token: Some(next.clone()),
				},
				&DecryptionSettings {
					sender_device_trust_requirement: TrustRequirement::Untrusted,
				},
			)
			.await?;
		// Saved only after the keys are stored, so a crash fetches them again.
		write_file(&self.since_file, &next)?;
		self.flush().await
	}

	/// Content of the `m.room.encrypted` event that carries this message to the owner's devices.
	pub async fn encrypt(&self, room: &str, content: &Value) -> Result<Value> {
		let room = RoomId::parse(room)?;
		let users = [self.owner.as_ref()];
		let mut refreshed = self.refreshed.lock().await;
		self.machine.update_tracked_users(users).await?;
		self.flush().await?;
		if refreshed.is_none_or(|at| at.elapsed() >= DEVICE_REFRESH) {
			let (id, request) = self.machine.query_keys_for_users(users);
			self.query(&id, &json!({ "device_keys": request.device_keys })).await?;
			*refreshed = Some(Instant::now());
		}
		if let Some((id, request)) = self.machine.get_missing_sessions(users.into_iter()).await? {
			self.claim(&id, &json!({ "one_time_keys": request.one_time_keys }))
				.await?;
		}
		let settings = EncryptionSettings {
			history_visibility: HistoryVisibility::Shared,
			sharing_strategy: CollectStrategy::AllDevices,
			..EncryptionSettings::default()
		};
		for request in self.machine.share_room_key(&room, users.into_iter(), settings).await? {
			self.send_to_device(&request).await?;
		}
		let raw = Raw::new(content)?.cast_unchecked();
		let encrypted = self
			.machine
			.encrypt_room_event_raw(&room, "m.room.message", &raw)
			.await?;
		Ok(serde_json::from_str(encrypted.content.json().get())?)
	}

	/// Opens an event the owner sent. Returns the type and content inside it.
	pub async fn decrypt(&self, room: &str, event: &str) -> std::result::Result<(String, Value), Sealed> {
		let later = |e: &dyn std::fmt::Display| Sealed::Later(e.to_string());
		let outer: Value = serde_json::from_str(event).map_err(|e| later(&e))?;
		let room = RoomId::parse(room).map_err(|e| later(&e))?;
		let raw = Raw::new(&outer).map_err(|e| later(&e))?.cast_unchecked();
		let settings = DecryptionSettings {
			sender_device_trust_requirement: TrustRequirement::Untrusted,
		};
		let decrypted = self
			.machine
			.decrypt_room_event(&raw, &room, &settings)
			.await
			.map_err(|e| later(&e))?;
		let info = &decrypted.encryption_info;
		if info.sender != self.owner {
			return Err(Sealed::Never("Not sent: the message was not written by you."));
		}
		trust(&info.verification_state)?;
		let mut inner: Value = serde_json::from_str(decrypted.event.json().get()).map_err(|e| later(&e))?;
		let kind = inner["type"].as_str().unwrap_or_default().to_owned();
		let mut content = inner["content"].take();
		// The relation travels outside the ciphertext.
		if let Some(relation) = outer["content"].get("m.relates_to")
			&& let Some(content) = content.as_object_mut()
		{
			content.entry("m.relates_to").or_insert_with(|| relation.clone());
		}
		Ok((kind, content))
	}
}

fn endpoint(base: &Url, path: &[&str]) -> Result<Url> {
	let mut url = base.clone();
	url.path_segments_mut()
		.map_err(|()| anyhow::anyhow!("homeserver URL cannot have a path"))?
		.pop_if_empty()
		.extend(path);
	Ok(url)
}

/// Takes one part of a sync answer; a missing part reads as empty.
fn field<T: DeserializeOwned + Default>(value: &mut Value) -> Result<T> {
	let value = value.take();
	if value.is_null() {
		return Ok(T::default());
	}
	Ok(serde_json::from_value(value)?)
}

fn without_nulls(mut value: Value) -> Value {
	if let Some(object) = value.as_object_mut() {
		object.retain(|_, v| !v.is_null());
	}
	value
}

#[cfg(test)]
mod tests {
	use super::*;
	use matrix_sdk_common::deserialized_responses::DeviceLinkProblem;

	#[test]
	fn only_the_owners_devices_may_send() {
		let level = |l| trust(&VerificationState::Unverified(l));
		assert!(trust(&VerificationState::Verified).is_ok());
		assert!(level(VerificationLevel::UnsignedDevice).is_ok());
		assert!(level(VerificationLevel::UnverifiedIdentity).is_ok());
		assert!(matches!(
			level(VerificationLevel::MismatchedSender),
			Err(Sealed::Never(_))
		));
		assert!(matches!(
			level(VerificationLevel::VerificationViolation),
			Err(Sealed::Never(_))
		));
		assert!(matches!(
			level(VerificationLevel::None(DeviceLinkProblem::MissingDevice)),
			Err(Sealed::Later(_))
		));
	}

	#[test]
	fn an_attachment_is_unreadable_without_its_key() {
		let (ciphertext, info) = encrypt_file(b"secret attachment").unwrap();
		assert_ne!(ciphertext, b"secret attachment");
		for key in ["v", "key", "iv", "hashes"] {
			assert!(!info[key].is_null(), "{key} in {info}");
		}
	}
}
