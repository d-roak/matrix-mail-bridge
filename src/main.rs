use anyhow::{Context, Result, ensure};
use matrix_mail_bridge::{
	appservice::{App, router},
	config::{Config, parse_accounts},
	engine::Engine,
	state::State,
};
use std::{sync::Arc, time::Duration};
use tokio::{
	signal::unix::{SignalKind, signal},
	sync::{Notify, watch},
};

#[tokio::main]
async fn main() -> Result<()> {
	// Fixed level: dependency debug logs could include requests.
	tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).init();
	ensure!(
		std::env::args().len() == 1,
		"no arguments are accepted; configure with MMB_ variables"
	);
	let config = Arc::new(Config::from_vars(std::env::vars())?);
	let accounts = std::fs::read_to_string(&config.accounts_file)
		.with_context(|| format!("cannot read {}", config.accounts_file.display()))?;
	let accounts = parse_accounts(&accounts)?;
	let state = Arc::new(State::open(&config.state_dir.join("bridge.db"))?);
	let wake = Arc::new(Notify::new());
	let mut engine = Engine::new(config.clone(), accounts, state.clone())?;

	let (stop, mut stopped) = watch::channel(false);
	let mut terminate = signal(SignalKind::terminate())?;
	tokio::spawn(async move {
		tokio::select! {
			_ = terminate.recv() => {}
			r = tokio::signal::ctrl_c() => if let Err(e) = r { tracing::error!(error = %e, "signal handler failed") },
		}
		stop.send_replace(true);
	});

	// Listening comes first: the homeserver may call while startup checks run.
	let listener = tokio::net::TcpListener::bind(config.listen).await?;
	let app = App {
		config: config.clone(),
		state,
		wake: wake.clone(),
	};
	let mut server_stop = stopped.clone();
	let server = tokio::spawn(async move {
		axum::serve(listener, router(app))
			.with_graceful_shutdown(async move {
				// An error means the sender is gone, which also means stop.
				let _ = server_stop.wait_for(|s| *s).await;
			})
			.await
	});

	tokio::select! {
		started = engine.start() => started?,
		_ = stopped.wait_for(|s| *s) => return Ok(()),
	}
	tracing::info!("bridge started");
	// A tick is never cancelled, so a send in flight finishes before shutdown.
	while !*stopped.borrow() {
		if let Err(e) = engine.tick().await {
			tracing::error!(error = %format!("{e:#}"), "will retry");
			tokio::select! {
				() = tokio::time::sleep(Duration::from_secs(5)) => {}
				_ = stopped.changed() => {}
			}
		}
		tokio::select! {
			() = tokio::time::sleep(Duration::from_secs(1)) => {}
			() = wake.notified() => {}
			_ = stopped.changed() => {}
		}
	}
	server.await??;
	Ok(())
}
