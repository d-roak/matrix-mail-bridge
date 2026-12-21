//! The few JMAP calls the bridge needs (RFC 8620, RFC 8621), for one account.

use crate::config::{Account, Secret};
use reqwest::{Method, Response, StatusCode, Url, header::LOCATION, redirect};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
/// Bytes of each body part the server is asked for.
const MAX_BODY_VALUE: u32 = 256 * 1024;
/// Upper bound on one API response.
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
pub const PAGE: u32 = 100;

const META: [&str; 7] = [
	"id",
	"threadId",
	"mailboxIds",
	"keywords",
	"receivedAt",
	"messageId",
	"size",
];
const FULL: [&str; 8] = [
	"from",
	"to",
	"cc",
	"replyTo",
	"subject",
	"inReplyTo",
	"references",
	"textBody",
];

#[derive(Debug)]
pub enum JmapError {
	/// Wrong address or app password.
	Auth,
	/// The server can no longer say what changed since the stored state.
	StateLost,
	/// One email came back in a shape the bridge cannot read.
	Malformed,
	/// Anything else: retry later.
	Failed(String),
}

impl std::fmt::Display for JmapError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Auth => f.write_str("mail server refused the login"),
			Self::StateLost => f.write_str("mail server cannot calculate changes"),
			Self::Malformed => f.write_str("mail server returned an unreadable email"),
			Self::Failed(e) => write!(f, "mail server: {e}"),
		}
	}
}

impl std::error::Error for JmapError {}

type Result<T> = std::result::Result<T, JmapError>;

fn failed(e: impl Into<String>) -> JmapError {
	JmapError::Failed(e.into())
}

fn network(e: reqwest::Error) -> JmapError {
	failed(e.without_url().to_string())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Address {
	pub name: Option<String>,
	pub email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
	pub part_id: Option<String>,
	pub blob_id: Option<String>,
	#[serde(rename = "type")]
	pub kind: Option<String>,
	pub name: Option<String>,
	#[serde(default)]
	pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyValue {
	pub value: String,
	#[serde(default)]
	pub is_truncated: bool,
}

/// Only the metadata is always present; the rest arrives with [`Session::email`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Email {
	pub id: String,
	pub thread_id: String,
	pub mailbox_ids: HashMap<String, bool>,
	pub keywords: Option<HashMap<String, bool>>,
	pub received_at: String,
	pub message_id: Option<Vec<String>>,
	pub size: u64,
	pub from: Option<Vec<Address>>,
	pub to: Option<Vec<Address>>,
	pub cc: Option<Vec<Address>>,
	pub reply_to: Option<Vec<Address>>,
	pub subject: Option<String>,
	pub in_reply_to: Option<Vec<String>>,
	pub references: Option<Vec<String>>,
	pub text_body: Option<Vec<Part>>,
	pub attachments: Option<Vec<Part>>,
	pub body_values: Option<HashMap<String, BodyValue>>,
}

impl Email {
	/// True if the email names no parent: neither In-Reply-To nor References. Only the full email
	/// carries the headers, so this is meaningful after [`Session::email`].
	#[must_use]
	pub fn headerless(&self) -> bool {
		let empty = |ids: &Option<Vec<String>>| ids.as_ref().is_none_or(Vec::is_empty);
		empty(&self.in_reply_to) && empty(&self.references)
	}
}

/// Mailbox ids by the role the bridge cares about.
#[derive(Debug, Clone, Default)]
pub struct Mailboxes {
	pub inbox: String,
	pub sent: Option<String>,
	pub drafts: Option<String>,
	/// Junk, Trash and Drafts.
	pub excluded: Vec<String>,
	/// Folders with the archive role, and a top-level folder named "Archive" that has no role.
	/// Only history import reads them.
	pub archive: Vec<String>,
}

#[derive(Debug)]
pub struct Changes {
	pub new_state: String,
	pub has_more: bool,
	/// Created and updated ids.
	pub ids: Vec<String>,
}

#[derive(Debug)]
pub struct Reply<'a> {
	pub from_name: Option<&'a str>,
	pub from: &'a str,
	pub identity: &'a str,
	pub to: &'a [String],
	pub cc: &'a [String],
	pub subject: &'a str,
	pub message_id: &'a str,
	pub in_reply_to: &'a [String],
	pub references: &'a [String],
	pub text: &'a str,
}

#[derive(Debug, PartialEq)]
pub enum Submission {
	Sent {
		email_id: String,
		thread_id: String,
	},
	/// Nothing left the server.
	NotSent(String),
	/// It may or may not have been sent. Never retried.
	Unknown(String),
}

#[derive(Debug, Clone)]
pub struct Identity {
	pub id: String,
	pub name: Option<String>,
	pub email: String,
}

/// A logged-in account: endpoint paths and ids from the session resource.
#[derive(Debug, Clone)]
pub struct Session {
	client: reqwest::Client,
	base: Url,
	user: String,
	password: Secret,
	account_id: String,
	api: Url,
	download: String,
}

/// The server advertises its public hostname. Only the path is used, against the configured
/// address, so the password never goes anywhere else.
fn rebase(base: &Url, advertised: &str) -> Result<Url> {
	let path = match advertised.split_once("://") {
		Some((_, rest)) => rest.find('/').map(|i| &rest[i..]),
		None => Some(advertised),
	};
	let path = path
		.filter(|p| p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\"))
		.ok_or_else(|| failed("session has an unusable URL"))?;
	let url = base.join(path).map_err(|_| failed("session has an unusable URL"))?;
	if url.origin() != base.origin() {
		return Err(failed("session URL leaves the mail server"));
	}
	Ok(url)
}

/// JMAP ids are limited to URL-safe characters (RFC 8620 section 1.2).
#[must_use]
pub fn valid_id(id: &str) -> bool {
	!id.is_empty() && id.len() <= 255 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn status_error(status: StatusCode) -> JmapError {
	match status.as_u16() {
		401 | 403 => JmapError::Auth,
		_ => failed(format!("status {status}")),
	}
}

async fn read_capped(mut response: Response, max: usize) -> Result<Option<Vec<u8>>> {
	let mut data = Vec::new();
	while let Some(chunk) = response.chunk().await.map_err(network)? {
		if data.len() + chunk.len() > max {
			return Ok(None);
		}
		data.extend_from_slice(&chunk);
	}
	Ok(Some(data))
}

fn parse<T: DeserializeOwned>(value: Value, what: &str) -> Result<T> {
	// serde errors can quote message content, so they are not passed on.
	serde_json::from_value(value).map_err(|_| failed(format!("unexpected {what}")))
}

fn text(value: &Value, what: &str) -> Result<String> {
	value
		.as_str()
		.map(str::to_owned)
		.ok_or_else(|| failed(format!("response has no {what}")))
}

/// A method error `type`, which is a fixed keyword and safe to show.
fn error_type(value: &Value) -> String {
	value["type"]
		.as_str()
		.unwrap_or("unknown")
		.chars()
		.filter(char::is_ascii_alphanumeric)
		.take(40)
		.collect()
}

fn classify_mailboxes(list: &[Value]) -> Result<Mailboxes> {
	let mut boxes = Mailboxes::default();
	for mailbox in list {
		let id = text(&mailbox["id"], "mailbox id")?;
		match mailbox["role"].as_str() {
			Some("inbox") => boxes.inbox = id,
			Some("sent") => boxes.sent = Some(id),
			Some("drafts") => {
				boxes.drafts = Some(id.clone());
				boxes.excluded.push(id);
			}
			Some("junk" | "trash") => boxes.excluded.push(id),
			Some("archive") => boxes.archive.push(id),
			// Mail copied in over IMAP can create the folder without a role.
			None if mailbox["parentId"].is_null()
				&& mailbox["name"]
					.as_str()
					.is_some_and(|n| n.eq_ignore_ascii_case("archive")) =>
			{
				boxes.archive.push(id);
			}
			_ => {}
		}
	}
	if boxes.inbox.is_empty() {
		return Err(failed("account has no inbox"));
	}
	Ok(boxes)
}

/// Reads the outcome of the send request. Everything that is not clearly one thing is `Unknown`.
fn outcome(responses: &[Value]) -> Submission {
	// Method errors that guarantee the method did nothing (RFC 8620 section 3.6.2).
	const NOTHING_DONE: [&str; 9] = [
		"invalidArguments",
		"invalidResultReference",
		"forbidden",
		"accountNotFound",
		"accountNotSupportedByMethod",
		"accountReadOnly",
		"unknownMethod",
		"requestTooLarge",
		"stateMismatch",
	];
	let find = |call: &str| responses.iter().find(|r| r[2] == call);
	let (Some(create), submit) = (find("create"), find("submit")) else {
		return Submission::Unknown("no answer for the draft".into());
	};
	let draft = &create[1]["created"]["m"];
	if draft.is_null() {
		let refused = &create[1]["notCreated"]["m"];
		return if !refused.is_null() {
			Submission::NotSent(format!("the server refused the message ({})", error_type(refused)))
		} else if create[0] == "error" && NOTHING_DONE.contains(&error_type(&create[1]).as_str()) {
			Submission::NotSent(format!("the server refused the message ({})", error_type(&create[1])))
		} else {
			Submission::Unknown("unclear answer for the draft".into())
		};
	}
	let Some(submit) = submit else {
		return Submission::Unknown("no answer for the submission".into());
	};
	if submit[0] == "error" {
		let kind = error_type(&submit[1]);
		return if NOTHING_DONE.contains(&kind.as_str()) {
			Submission::NotSent(format!("the server refused to send ({kind})"))
		} else {
			Submission::Unknown(kind)
		};
	}
	let refused = &submit[1]["notCreated"]["s"];
	if !refused.is_null() {
		let kind = error_type(refused);
		return if kind == "serverFail" || kind == "serverPartialFail" {
			Submission::Unknown(kind)
		} else {
			Submission::NotSent(format!("the server refused to send ({kind})"))
		};
	}
	match (
		submit[1]["created"]["s"].is_object(),
		draft["id"].as_str(),
		draft["threadId"].as_str(),
	) {
		(true, Some(id), Some(thread)) => Submission::Sent {
			email_id: id.to_owned(),
			thread_id: thread.to_owned(),
		},
		_ => Submission::Unknown("unclear answer for the submission".into()),
	}
}

impl Session {
	pub async fn connect(base: &Url, account: &Account) -> Result<Self> {
		let client = reqwest::Client::builder()
			.timeout(Duration::from_secs(60))
			.redirect(redirect::Policy::none())
			.no_proxy()
			.build()
			.map_err(network)?;
		let mut url = rebase(base, "/.well-known/jmap")?;
		let mut response = None;
		for _ in 0..3 {
			let got = client
				.get(url.clone())
				.basic_auth(&account.address, Some(account.password.expose()))
				.send()
				.await
				.map_err(network)?;
			if !got.status().is_redirection() {
				response = Some(got);
				break;
			}
			let location = got.headers().get(LOCATION).and_then(|l| l.to_str().ok());
			url = rebase(base, location.unwrap_or_default())?;
		}
		let response = response.ok_or_else(|| failed("too many redirects"))?;
		if !response.status().is_success() {
			return Err(status_error(response.status()));
		}
		let session: Value = response.json().await.map_err(network)?;
		for capability in [CORE, MAIL, SUBMISSION] {
			if session["capabilities"].get(capability).is_none() {
				return Err(failed(format!("server or app password lacks {capability}")));
			}
		}
		let account_id = text(&session["primaryAccounts"][MAIL], "mail account")?;
		Ok(Self {
			api: rebase(base, &text(&session["apiUrl"], "apiUrl")?)?,
			download: text(&session["downloadUrl"], "downloadUrl")?,
			client,
			base: base.clone(),
			user: account.address.clone(),
			password: account.password.clone(),
			account_id,
		})
	}

	fn request(&self, method: Method, url: Url) -> reqwest::RequestBuilder {
		self.client
			.request(method, url)
			.basic_auth(&self.user, Some(self.password.expose()))
	}

	fn envelope(&self, calls: &[(&str, Value, &str)]) -> Value {
		let calls: Vec<Value> = calls
			.iter()
			.map(|(name, args, id)| {
				let mut args = args.clone();
				args["accountId"] = json!(self.account_id);
				json!([name, args, id])
			})
			.collect();
		json!({ "using": [CORE, MAIL, SUBMISSION], "methodCalls": calls })
	}

	async fn call(&self, name: &str, args: Value) -> Result<Value> {
		let body = self.envelope(&[(name, args, "0")]);
		let response = self
			.request(Method::POST, self.api.clone())
			.json(&body)
			.send()
			.await
			.map_err(network)?;
		if !response.status().is_success() {
			return Err(status_error(response.status()));
		}
		let data = read_capped(response, MAX_RESPONSE)
			.await?
			.ok_or_else(|| failed("response is too large"))?;
		let mut value: Value = serde_json::from_slice(&data).map_err(|_| failed("response is not JSON"))?;
		let mut first = value["methodResponses"][0].take();
		if first[0] == name {
			return Ok(first[1].take());
		}
		let kind = error_type(&first[1]);
		// Stalwart answers invalidArguments, not cannotCalculateChanges, to a state it cannot read.
		if name == "Email/changes" && matches!(kind.as_str(), "cannotCalculateChanges" | "invalidArguments") {
			return Err(JmapError::StateLost);
		}
		Err(failed(format!("{name} failed: {kind}")))
	}

	pub async fn mailboxes(&self) -> Result<Mailboxes> {
		let result = self
			.call(
				"Mailbox/get",
				json!({ "ids": null, "properties": ["id", "role", "name", "parentId"] }),
			)
			.await?;
		classify_mailboxes(result["list"].as_array().map_or(&[][..], Vec::as_slice))
	}

	pub async fn identities(&self) -> Result<Vec<Identity>> {
		let result = self.call("Identity/get", json!({ "ids": null })).await?;
		result["list"]
			.as_array()
			.into_iter()
			.flatten()
			.map(|i| {
				Ok(Identity {
					id: text(&i["id"], "identity id")?,
					name: i["name"].as_str().map(str::to_owned),
					email: text(&i["email"], "identity address")?,
				})
			})
			.collect()
	}

	/// The current Email state.
	pub async fn state(&self) -> Result<String> {
		let result = self.call("Email/get", json!({ "ids": [] })).await?;
		text(&result["state"], "state")
	}

	pub async fn changes(&self, since: &str) -> Result<Changes> {
		let result = self
			.call("Email/changes", json!({ "sinceState": since, "maxChanges": PAGE }))
			.await?;
		let mut ids = Vec::new();
		for key in ["created", "updated"] {
			let list: Vec<String> = parse(result[key].clone(), "change list")?;
			ids.extend(list);
		}
		let new_state = text(&result["newState"], "newState")?;
		let has_more = result["hasMoreChanges"].as_bool().unwrap_or(false);
		if has_more && new_state == since {
			return Err(failed("changes do not advance"));
		}
		Ok(Changes {
			new_state,
			has_more,
			ids,
		})
	}

	/// Ids in one mailbox received at or after `after` and before `before`, oldest first.
	pub async fn query_window(&self, mailbox: &str, after: &str, before: &str, position: usize) -> Result<Vec<String>> {
		let args = json!({
			"filter": { "inMailbox": mailbox, "after": after, "before": before },
			"sort": [{ "property": "receivedAt", "isAscending": true }],
			"position": position,
			"limit": PAGE,
		});
		let result = self.call("Email/query", args).await?;
		parse(result["ids"].clone(), "id list")
	}

	/// Metadata and From of up to [`PAGE`] emails, plus the number of unreadable ones. Each is parsed
	/// on its own, so one odd email cannot stop a history import.
	pub async fn history_metadata(&self, ids: &[String]) -> Result<(Vec<Email>, usize)> {
		let properties: Vec<&str> = META.iter().copied().chain(["from"]).collect();
		let result = self
			.call("Email/get", json!({ "ids": ids, "properties": properties }))
			.await?;
		let list: Vec<Value> = parse(result["list"].clone(), "email list")?;
		let total = list.len();
		let emails: Vec<Email> = list
			.into_iter()
			.filter_map(|e| serde_json::from_value(e).ok())
			.collect();
		let unreadable = total - emails.len();
		Ok((emails, unreadable))
	}

	/// Ids received at or after `after` (a UTCDate), oldest first, optionally in one mailbox and newest first.
	pub async fn query(
		&self,
		after: Option<&str>,
		mailbox: Option<&str>,
		ascending: bool,
		position: usize,
		limit: u32,
	) -> Result<Vec<String>> {
		let mut filter = json!({});
		if let Some(after) = after {
			filter["after"] = json!(after);
		}
		if let Some(mailbox) = mailbox {
			filter["inMailbox"] = json!(mailbox);
		}
		let mut args = json!({
			"sort": [{ "property": "receivedAt", "isAscending": ascending }],
			"position": position,
			"limit": limit,
		});
		if filter.as_object().is_some_and(|f| !f.is_empty()) {
			args["filter"] = filter;
		}
		let result = self.call("Email/query", args).await?;
		parse(result["ids"].clone(), "id list")
	}

	/// Metadata of up to [`PAGE`] emails. Ids that no longer exist are left out.
	pub async fn metadata(&self, ids: &[String]) -> Result<Vec<Email>> {
		let result = self
			.call("Email/get", json!({ "ids": ids, "properties": META }))
			.await?;
		parse(result["list"].clone(), "email list")
	}

	pub async fn email(&self, id: &str) -> Result<Option<Email>> {
		let mut properties: Vec<&str> = META.iter().chain(&FULL).copied().collect();
		properties.extend(["attachments", "bodyValues"]);
		let args = json!({
			"ids": [id],
			"properties": properties,
			"bodyProperties": ["partId", "blobId", "type", "name", "size"],
			"fetchTextBodyValues": true,
			"maxBodyValueBytes": MAX_BODY_VALUE,
		});
		let result = self.call("Email/get", args).await?;
		let list: Vec<Email> = parse(result["list"].clone(), "email").map_err(|_| JmapError::Malformed)?;
		Ok(list.into_iter().next())
	}

	/// `None` if the blob is larger than `max` or gone.
	pub async fn download(&self, blob: &str, max: usize) -> Result<Option<Vec<u8>>> {
		if !valid_id(blob) || !valid_id(&self.account_id) {
			return Err(failed("invalid blob or account id"));
		}
		let url = self
			.download
			.replace("{accountId}", &self.account_id)
			.replace("{blobId}", blob)
			.replace("{name}", "attachment")
			.replace("{type}", "application%2Foctet-stream");
		let response = self
			.request(Method::GET, rebase(&self.base, &url)?)
			.send()
			.await
			.map_err(network)?;
		match response.status() {
			s if s.is_success() => read_capped(response, max).await,
			StatusCode::NOT_FOUND => Ok(None),
			s => Err(status_error(s)),
		}
	}

	/// Creates the message and submits it in one request, to exactly the listed recipients.
	/// Called at most once per reply.
	pub async fn submit(&self, reply: &Reply<'_>, drafts: &str, sent: &str) -> Submission {
		let list = |all: &[String]| all.iter().map(|e| json!({ "email": e })).collect::<Vec<_>>();
		let everyone: Vec<Value> = reply.to.iter().chain(reply.cc).map(|e| json!({ "email": e })).collect();
		let mut email = json!({
			"mailboxIds": { drafts: true },
			"keywords": { "$draft": true, "$seen": true },
			"from": [{ "name": reply.from_name, "email": reply.from }],
			"to": list(reply.to),
			"subject": reply.subject,
			"messageId": [reply.message_id],
			"textBody": [{ "partId": "t", "type": "text/plain" }],
			"bodyValues": { "t": { "value": reply.text } },
		});
		if !reply.cc.is_empty() {
			email["cc"] = json!(list(reply.cc));
		}
		if !reply.in_reply_to.is_empty() {
			email["inReplyTo"] = json!(reply.in_reply_to);
		}
		if !reply.references.is_empty() {
			email["references"] = json!(reply.references);
		}
		let on_success = json!({ "#s": {
			"mailboxIds": { sent: true },
			"keywords/$draft": null,
		}});
		let body = self.envelope(&[
			("Email/set", json!({ "create": { "m": email } }), "create"),
			(
				"EmailSubmission/set",
				json!({
					"create": { "s": {
						"identityId": reply.identity,
						"emailId": "#m",
						"envelope": { "mailFrom": { "email": reply.from }, "rcptTo": everyone },
					}},
					"onSuccessUpdateEmail": on_success,
				}),
				"submit",
			),
		]);
		let response = match self.request(Method::POST, self.api.clone()).json(&body).send().await {
			Ok(response) => response,
			// No connection means no request.
			Err(e) if e.is_connect() => return Submission::NotSent("cannot connect to the mail server".into()),
			Err(e) => return Submission::Unknown(e.without_url().to_string()),
		};
		match response.status().as_u16() {
			200 => {}
			status @ (400 | 401 | 403 | 404 | 413 | 429) => {
				return Submission::NotSent(format!("the mail server answered {status}"));
			}
			status => return Submission::Unknown(format!("status {status}")),
		}
		let Ok(value) = response.json::<Value>().await else {
			return Submission::Unknown("unreadable answer".into());
		};
		let responses = value["methodResponses"].as_array().cloned().unwrap_or_default();
		let result = outcome(&responses);
		if matches!(result, Submission::NotSent(_))
			&& let Some(draft) = responses.iter().find_map(|r| r[1]["created"]["m"]["id"].as_str())
			&& let Err(e) = self.call("Email/set", json!({ "destroy": [draft] })).await
		{
			tracing::warn!(error = %e, "cannot remove the unsent draft");
		}
		result
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn headerless_means_no_in_reply_to_and_no_references() {
		let email = |extra: Value| -> Email {
			let mut base = json!({
				"id": "e", "threadId": "t", "mailboxIds": {}, "receivedAt": "2026-01-01T00:00:00Z", "size": 1,
			});
			base.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
			serde_json::from_value(base).unwrap()
		};
		assert!(email(json!({})).headerless());
		assert!(email(json!({ "inReplyTo": null, "references": [] })).headerless());
		assert!(!email(json!({ "inReplyTo": ["<a@x.test>"] })).headerless());
		assert!(!email(json!({ "references": ["<a@x.test>"] })).headerless());
	}

	#[test]
	fn session_urls_stay_on_the_configured_server() {
		let base = Url::parse("http://stalwart:8080").unwrap();
		for advertised in ["https://mail.example.test/jmap/", "/jmap/"] {
			assert_eq!(
				rebase(&base, advertised).unwrap().as_str(),
				"http://stalwart:8080/jmap/"
			);
		}
		for bad in [
			"",
			"jmap/",
			"https://evil.test",
			"//evil.test/x",
			"/\\evil.test/x",
			"https://a//evil.test",
		] {
			assert!(rebase(&base, bad).is_err(), "{bad}");
		}
		assert!(valid_id("cc1nhd-_w"));
		for bad in ["", "a/b", "a?x", "..", "a b"] {
			assert!(!valid_id(bad), "{bad}");
		}
	}

	#[test]
	fn archive_folder_by_role_or_name() {
		let boxes = classify_mailboxes(&[
			json!({"id": "in", "role": "inbox", "name": "Inbox"}),
			json!({"id": "role", "role": "archive", "name": "Old"}),
			json!({"id": "named", "role": null, "name": "Archive", "parentId": null}),
			json!({"id": "nested", "role": null, "name": "Archive", "parentId": "named"}),
			json!({"id": "other", "role": null, "name": "Archived stuff"}),
			// A role wins over the name.
			json!({"id": "bin", "role": "trash", "name": "Archive"}),
		])
		.unwrap();
		assert_eq!(boxes.archive, ["role", "named"]);
		assert_eq!(boxes.excluded, ["bin"]);
		assert!(classify_mailboxes(&[json!({"id": "a", "name": "Archive"})]).is_err());
	}

	fn run(responses: Value) -> Submission {
		outcome(responses.as_array().unwrap())
	}

	#[test]
	fn send_outcomes() {
		let draft = json!(["Email/set", {"created": {"m": {"id": "e1", "threadId": "t1"}}}, "create"]);
		let ok = json!(["EmailSubmission/set", {"created": {"s": {"id": "1"}}}, "submit"]);
		assert!(matches!(run(json!([draft, ok])), Submission::Sent { .. }));
		for responses in [
			json!([["Email/set", {"notCreated": {"m": {"type": "invalidProperties"}}}, "create"]]),
			json!([["error", {"type": "invalidArguments"}, "create"]]),
			json!([draft, ["EmailSubmission/set", {"notCreated": {"s": {"type": "forbiddenToSend"}}}, "submit"]]),
			json!([draft, ["error", {"type": "forbidden"}, "submit"]]),
		] {
			assert!(matches!(run(responses.clone()), Submission::NotSent(_)), "{responses}");
		}
		for responses in [
			json!([]),
			json!([draft]),
			json!([draft, ["error", {"type": "serverFail"}, "submit"]]),
			json!([draft, ["error", {"type": "serverPartialFail"}, "submit"]]),
			json!([draft, ["EmailSubmission/set", {"notCreated": {"s": {"type": "serverFail"}}}, "submit"]]),
			json!([draft, ["EmailSubmission/set", {}, "submit"]]),
			json!([["error", {"type": "serverFail"}, "create"], ok]),
		] {
			assert!(matches!(run(responses.clone()), Submission::Unknown(_)), "{responses}");
		}
	}
}
