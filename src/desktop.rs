//! Explicit desktop convenience only. The installed shortcut starts the
//! ordinary loopback server, then asks the OS to open its own local UI.
//! No shell command, remote URL, browser install, or implicit service launch.
#[cfg(windows)]
use anyhow::Context;
use anyhow::{Result, ensure};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;

fn local_ui(address: SocketAddr) -> Result<String> {
    ensure!(
        address.ip().is_loopback() && address.port() != 0,
        "desktop UI requires a bound loopback address"
    );
    Ok(format!("http://{address}/ui"))
}

#[cfg(windows)]
fn windows_program(root: &std::path::Path) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};
    // Use the OS system directory, never CWD or PATH executable lookup.
    // Refuse network/device/relative paths and linked directory components.
    // The caller's process environment is not a security boundary against
    // that same local owner; this command never elevates.
    let mut parts = root.components();
    ensure!(
        matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            && matches!(parts.next(), Some(Component::RootDir))
            && matches!(parts.next(), Some(Component::Normal(name)) if name.to_str().is_some_and(|s| s.eq_ignore_ascii_case("Windows")))
            && parts.next().is_none(),
        "Default browser helper requires the standard Windows system directory"
    );
    for ancestor in root.ancestors() {
        let meta = std::fs::symlink_metadata(ancestor)?;
        ensure!(
            meta.is_dir() && meta.file_attributes() & 0x400 == 0,
            "linked Windows system directory refused"
        );
    }
    let program = root.join("explorer.exe");
    let meta = std::fs::symlink_metadata(&program)?;
    ensure!(
        meta.is_file() && meta.file_attributes() & 0x400 == 0,
        "Windows browser helper unavailable"
    );
    Ok(program)
}

fn browser_program() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let root =
            std::env::var_os("SystemRoot").context("Windows system directory unavailable")?;
        windows_program(&PathBuf::from(root))
    }
    #[cfg(target_os = "linux")]
    {
        let program = PathBuf::from("/usr/bin/xdg-open");
        ensure!(program.is_file(), "default browser helper unavailable");
        Ok(program)
    }
    #[cfg(target_os = "macos")]
    {
        let program = PathBuf::from("/usr/bin/open");
        ensure!(program.is_file(), "default browser helper unavailable");
        Ok(program)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("default browser helper unavailable")
    }
}

/// The server has already bound its actual loopback port, locked its store,
/// initialized its engine/worker configuration, and printed the local URL.
/// A browser launch failure never shuts it down. No browser is opened by
/// plain `serve`, installation, or an occupied/failed server startup.
pub(crate) fn open_bound_ui(address: SocketAddr) {
    tokio::spawn(async move {
        if launch_bound_ui(address, browser_program).await.is_err() {
            eprintln!("Browser not opened. Open the local UI address shown above.");
        }
    });
}

/// The resolver is fixed at the production call site. Separating it keeps
/// tests from corrupting process-wide OS system variables to model a missing
/// helper. There is no CLI, environment or network override for the program.
async fn launch_bound_ui(
    address: SocketAddr,
    resolve: impl FnOnce() -> Result<PathBuf>,
) -> Result<()> {
    let url = local_ui(address)?;
    let program = resolve()?;
    let mut child = tokio::process::Command::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    ensure!(
        child.wait().await?.success(),
        "default browser helper failed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_bound_loopback_ui_is_openable() -> Result<()> {
        assert_eq!(
            local_ui("127.0.0.1:49153".parse()?)?,
            "http://127.0.0.1:49153/ui"
        );
        assert_eq!(local_ui("[::1]:49154".parse()?)?, "http://[::1]:49154/ui");
        for candidate in [
            "0.0.0.0:11434",
            "192.0.2.1:443",
            "[::]:11434",
            "127.0.0.1:0",
            "[::1]:0",
        ] {
            assert!(local_ui(candidate.parse()?).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn actual_helper_refusal_or_spawn_failure_keeps_bound_http_listener() -> Result<()> {
        // A real isolated loopback HTTP listener, not a production Node or
        // a browser. Use the same launch routine and a test-only resolver
        // rather than altering SystemRoot (which Windows itself may need).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let url = local_ui(address)?;
        let app =
            axum::Router::new().route("/ui", axum::routing::get(|| async { "local UI fixture" }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let result: Result<()> = async {
            let root = tempfile::tempdir()?;
            #[cfg(windows)]
            let resolve_refused = || windows_program(&root.path().join("nonstandard-system"));
            #[cfg(not(windows))]
            let resolve_refused =
                || -> Result<PathBuf> { anyhow::bail!("default browser helper unavailable") };
            assert!(launch_bound_ui(address, resolve_refused).await.is_err());
            let missing = root.path().join("missing-browser-helper.exe");
            assert!(launch_bound_ui(address, || Ok(missing)).await.is_err());
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()?
                .get(&url)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await?;
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(response.text().await?, "local UI fixture");
            Ok(())
        }
        .await;
        server.abort();
        let _ = server.await;
        result
    }

    #[cfg(windows)]
    #[test]
    fn windows_helper_never_searches_relative_network_or_device_paths() {
        for root in [
            r"Windows",
            r"C:Windows",
            r"\\host\share\Windows",
            r"\\?\C:\Windows",
            r"C:\Windows\..\Other",
            r"C:\",
            r"C:\Users\Fixture\Windows",
        ] {
            assert!(windows_program(std::path::Path::new(root)).is_err());
        }
        if let Some(root) = std::env::var_os("SystemRoot") {
            let root = PathBuf::from(root);
            // Nonstandard installations have the manual-URL fallback.
            if root.file_name().is_some_and(|n| {
                n.to_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case("Windows"))
            }) {
                assert_eq!(windows_program(&root).unwrap(), root.join("explorer.exe"));
            }
        }
    }
}
