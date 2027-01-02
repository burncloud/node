#![forbid(unsafe_code)]

#[cfg(feature = "inference")]
mod admission;
mod api;
mod cli;
#[cfg(feature = "inference")]
mod compat;
mod config;
#[cfg(feature = "inference")]
mod cpu;
mod desktop;
mod diagnostics;
#[cfg(feature = "inference")]
mod direct;
#[cfg(feature = "inference")]
mod engine;
#[cfg(feature = "inference")]
mod external_engine;
mod hardware;
mod modelfile;
mod options;
mod p2p;
mod pilot;
#[cfg(feature = "inference")]
mod prompt;
#[cfg(feature = "inference")]
mod protocol;
#[cfg(feature = "inference")]
mod qwen_profile;
mod starter_notice;
mod store;
mod time_compat;
#[cfg(feature = "inference")]
mod tools;
mod transport;
mod verification;
#[cfg(feature = "inference")]
mod worker;
#[cfg(all(windows, feature = "inference"))]
mod worker_key_windows;
#[cfg(feature = "inference")]
mod worker_recovery;
#[cfg(feature = "inference")]
mod worker_thermal;

use anyhow::{Context, Result, ensure};

fn base_url() -> String {
    let mut host =
        crate::config::var("BURNCLOUD_HOST").unwrap_or_else(|_| "127.0.0.1:11434".into());
    if !host.contains("://") {
        host = format!("http://{host}");
    }
    if let Ok(mut url) = reqwest::Url::parse(&host) {
        if url.port().is_none() && !host.ends_with(":80") && !host.ends_with(":443") {
            let _ = url.set_port(Some(11434));
        }
        return url.as_str().trim_end_matches('/').to_owned();
    }
    host
}

async fn serve(open_ui: bool) -> Result<()> {
    serve_local(
        #[cfg(feature = "inference")]
        None,
        open_ui,
    )
    .await
}

// A combined engine-install-and-serve command passes an exact verified
// selection directly. Never mutate the process environment or start a
// second daemon to communicate the selected package.
#[cfg(feature = "inference")]
async fn serve_with_engine(selected: Option<external_engine::VerifiedBundle>) -> Result<()> {
    serve_local(selected, false).await
}

async fn serve_local(
    #[cfg(feature = "inference")] selected: Option<external_engine::VerifiedBundle>,
    open_ui: bool,
) -> Result<()> {
    #[cfg(not(feature = "inference"))]
    ensure!(
        ![
            "PORT",
            "MODEL",
            "SHA256",
            "KEY_FILE",
            "MAX_TOKENS",
            "ATTEMPT_LIMIT"
        ]
        .iter()
        .any(|suffix| std::env::var_os(format!("BURNCLOUD_WORKER_{suffix}")).is_some()),
        "this peer-only build cannot serve a shared Worker"
    );
    let url = reqwest::Url::parse(&base_url()).context("invalid BURNCLOUD_HOST")?;
    ensure!(
        url.scheme() == "http"
            && url.path() == "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "serve expects a local HTTP address"
    );
    let host = url.host_str().context("BURNCLOUD_HOST requires a host")?;
    let port = url.port_or_known_default().context("invalid port")?;
    let address = match host {
        "localhost" => std::net::Ipv4Addr::LOCALHOST.into(),
        other => other
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .context("use a loopback IP or localhost")?,
    };
    ensure!(
        address.is_loopback(),
        "BurnCloud Node serves local clients only. Use a loopback IP."
    );
    let listener = tokio::net::TcpListener::bind((address, port))
        .await
        .with_context(|| {
            format!("cannot bind {address} port {port}. Set BURNCLOUD_HOST to an unused address")
        })?;
    let root = config::models()?;
    // Each daemon owns its grants in memory. Two processes on the same
    // store could otherwise race revocations or overwrite saved contacts.
    std::fs::create_dir_all(&root)?;
    let owner = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(".daemon.lock"))?;
    owner
        .try_lock()
        .context("BURNCLOUD_MODELS is already in use by another daemon")?;
    let store = store::Store::new(root)?;
    store.network.restore().await?;
    #[cfg(feature = "inference")]
    let engine = match selected {
        Some(bundle) => engine::Engine::with_bundle(Some(bundle))?,
        None => engine::Engine::new_for_store(&store)?,
    };
    #[cfg(feature = "inference")]
    let engine_shutdown = engine.clone();
    #[cfg(feature = "inference")]
    let worker = worker::Worker::bind(store.clone(), engine.clone()).await?;
    let app = api::router(
        store,
        #[cfg(feature = "inference")]
        engine,
        #[cfg(feature = "inference")]
        worker.as_ref().map(|(_, w)| w.clone()),
    );
    let bound = listener.local_addr()?;
    eprintln!(
        "BurnCloud Node {} · http://{}/ui",
        env!("CARGO_PKG_VERSION"),
        bound
    );
    if open_ui {
        eprintln!("Keep this Node window open; Ctrl+C stops the local service.");
        desktop::open_bound_ui(bound);
    }
    #[cfg(feature = "inference")]
    if let Some((worker_listener, worker)) = worker {
        eprintln!(
            "BurnCloud Worker · http://{}",
            worker_listener.local_addr()?
        );
        let (shutdown, local_rx) = tokio::sync::watch::channel(false);
        let mut worker_rx = local_rx.clone();
        let mut local_rx = local_rx;
        let signal = tokio::spawn(async move {
            shutdown_signal().await;
            let _ = shutdown.send(true);
        });
        let result = tokio::try_join!(
            async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = local_rx.changed().await;
                    })
                    .await
            },
            async move {
                axum::serve(worker_listener, worker.router())
                    .with_graceful_shutdown(async move {
                        let _ = worker_rx.changed().await;
                    })
                    .await
            }
        );
        signal.abort();
        engine_shutdown.shutdown().await?;
        result?;
        return Ok(());
    }
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            shutdown_signal().await;
        })
        .await;
    #[cfg(feature = "inference")]
    engine_shutdown.shutdown().await?;
    result?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(all(target_os = "linux", feature = "inference"))]
    {
        let mut args = std::env::args_os().skip(1);
        if args.next().is_some_and(|a| a == "__external-engine-child") {
            return external_engine::exec_child(args);
        }
    }
    cli::run().await
}
