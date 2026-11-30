//! The "Email" space, and the last step of a room made by history import.

use super::Engine;
use crate::matrix::MatrixError;
use anyhow::Result;
use serde_json::json;
use std::time::Instant;

/// Ghost rooms are `mail_<32 hex>_<thread>`, so this alias cannot collide with one.
const ALIAS: &str = "mail_space";
/// Rooms handled per tick.
const ROOMS_PER_TICK: u32 = 20;

impl Engine {
	/// Invites the owner to filled history rooms and lists new rooms in the space. A failure is
	/// retried later and never holds up mail.
	pub(super) async fn organise(&mut self) {
		if self.space.waiting() {
			return;
		}
		match self.organise_once().await {
			Ok(()) => self.space.failures = 0,
			Err(e) => {
				tracing::error!(error = %format!("{e:#}"), "cannot organise rooms; will retry");
				let wait = self.space.failed(self.poll);
				self.space.due = Some(Instant::now() + wait);
			}
		}
	}

	async fn organise_once(&self) -> Result<()> {
		let mut failure = None;
		let waiting = self.state.rooms_to_invite(self.config.history.is_none())?;
		for room in waiting.iter().take(ROOMS_PER_TICK as usize) {
			// One room that cannot be joined must not keep the owner out of the others.
			if let Err(e) = self.welcome(room).await {
				failure = Some(e);
			}
		}
		self.list_rooms().await?;
		failure.map_or(Ok(()), Err)
	}

	async fn list_rooms(&self) -> Result<()> {
		let space = match self.state.meta("space")? {
			Some(space) => space,
			None => {
				// The fixed alias returns the same space if a crash lost the id.
				let space = self.matrix.create_space(ALIAS).await?;
				self.state.set_meta("space", &space)?;
				self.ensure_owner(&space).await?;
				space
			}
		};
		let rooms = self.state.rooms_outside_space(ROOMS_PER_TICK)?;
		if rooms.is_empty() {
			return Ok(());
		}
		// Like a thread room, the space invites an owner who left again only when something new arrives.
		self.ensure_owner(&space).await?;
		let via = [&self.config.server_name];
		for room in rooms {
			let child = self
				.matrix
				.set_state(&space, "m.space.child", &room, json!({ "via": via }))
				.await;
			let parent = match child {
				Ok(()) => {
					let content = json!({ "via": via, "canonical": true });
					self.matrix.set_state(&room, "m.space.parent", &space, content).await
				}
				Err(e) => Err(e),
			};
			match parent {
				Ok(()) => {}
				// Retrying a refusal would block the rooms behind this one.
				Err(e @ MatrixError::Refused { .. }) => {
					tracing::error!(room, error = %e, "cannot add room to the space");
				}
				Err(e) => return Err(e.into()),
			}
			self.state.set_spaced(&room)?;
		}
		Ok(())
	}

	/// Brings the owner into a room made by history import, with its history already read. The
	/// marker is removed last, so a crash repeats the whole step.
	pub(super) async fn welcome(&self, room: &str) -> Result<()> {
		self.ensure_owner(room).await?;
		if let Some(event) = self.state.last_event(room)? {
			self.mark_read(room, &event).await?;
		}
		self.state.set_invited(room)
	}

	/// Does nothing without a double puppet: nobody else may move the owner's read position.
	pub(super) async fn mark_read(&self, room: &str, event: &str) -> Result<()> {
		if self.config.doublepuppet_token.is_none() {
			return Ok(());
		}
		match self.matrix.mark_read(room, event).await {
			Ok(()) => Ok(()),
			Err(e @ MatrixError::Refused { .. }) => {
				tracing::warn!(room, error = %e, "cannot mark imported mail as read");
				Ok(())
			}
			Err(e) => Err(e.into()),
		}
	}
}
