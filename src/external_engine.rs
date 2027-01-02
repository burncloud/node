//! Official llama.cpp process boundary. No llama.cpp FFI or native linkage.
//! Pinned upstream package inventories; only Linux x64 CPU is runtime-tested.
pub(crate) mod install;
use anyhow::{Context, Result, ensure};
use reqwest::{Client, StatusCode, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    sync::mpsc,
};

const CATALOG: &str = include_str!("../engines/llama-b13799.json");
const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct Catalog {
    tag: String,
    assets: Vec<Asset>,
    linux_x64_cpu_verified_bundle: BundleRecord,
    linux_x64_cuda13_verified_bundle: BundleRecord,
    windows_x64_cpu_verified_bundle: BundleRecord,
    windows_x64_cuda13_verified_bundle: BundleRecord,
    windows_x64_vulkan_verified_bundle: BundleRecord,
}
#[derive(Clone, Deserialize)]
struct Asset {
    name: String,
    bytes: u64,
    sha256: String,
    url: String,
}
#[derive(Clone, Deserialize)]
struct BundleRecord {
    executable: String,
    entries: Vec<Entry>,
}
#[derive(Clone, Deserialize)]
struct Entry {
    path: String,
    bytes: Option<u64>,
    sha256: Option<String>,
    symlink: Option<String>,
}

fn leaf(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}

#[derive(Clone)]
pub(crate) struct VerifiedBundle {
    root: PathBuf,
    executable: PathBuf,
    backend: install::Backend,
    record: BundleRecord,
}
impl VerifiedBundle {
    fn configured_selection() -> Result<Option<(PathBuf, install::Backend)>> {
        if let Some(root) = crate::config::var_os("BURNCLOUD_LLAMA_ENGINE_DIR") {
            ensure!(!root.is_empty(), "empty BURNCLOUD_LLAMA_ENGINE_DIR");
            if root == "off" {
                return Ok(None);
            }
            return Ok(Some((PathBuf::from(root), install::configured_backend()?)));
        }
        let Some(home) = std::env::home_dir() else {
            return Ok(None);
        };
        // Read the backend preference once: path and backend must refer to
        // the same committed selection even if another request updates it.
        let preferred = install::preferred_backend(&home)?;
        let backend = match preferred {
            Some(b) => b,
            None => install::configured_backend()?,
        };
        let root = install::default_directory(&home, backend);
        if root.try_exists()? || std::fs::symlink_metadata(&root).is_ok() {
            Ok(Some((root, backend)))
        } else {
            ensure!(
                preferred.is_none(),
                "selected official engine is missing; reinstall it or explicitly reset engine selection"
            );
            Ok(None)
        }
    }

    pub(crate) fn configured_root() -> Result<Option<PathBuf>> {
        Ok(Self::configured_selection()?.map(|(root, _)| root))
    }

    pub(crate) fn configured() -> Result<Option<Self>> {
        let Some((root, backend)) = Self::configured_selection()? else {
            return Ok(None);
        };
        let selection = install::Selection::current(backend)?;
        Self::verify(&root, selection.record, backend).map(Some)
    }

    #[cfg(test)]
    pub(crate) fn linux_cpu(root: &Path) -> Result<Self> {
        ensure!(
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
            "Linux x64 CPU only"
        );
        Self::verify(
            root,
            serde_json::from_str::<Catalog>(CATALOG)?.linux_x64_cpu_verified_bundle,
            install::Backend::Cpu,
        )
    }

    /// Verify all exact bytes and relative symlinks, not just the main binary.
    fn verify(root: &Path, record: BundleRecord, backend: install::Backend) -> Result<Self> {
        ensure!(
            root.is_absolute() && root.is_dir() && !root.is_symlink(),
            "expected an absolute real engine directory"
        );
        #[cfg(windows)]
        for path in root.ancestors() {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                std::fs::symlink_metadata(path)?.file_attributes() & 0x400 == 0,
                "engine directory must not traverse reparse points"
            );
        }
        let root = root.canonicalize()?;

        let expected: BTreeSet<_> = record.entries.iter().map(|r| r.path.clone()).collect();
        ensure!(
            expected.len() == record.entries.len(),
            "duplicate engine inventory paths"
        );
        let actual = std::fs::read_dir(&root)?
            .map(|r| {
                r?.file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid engine filename"))
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(actual == expected, "official engine bundle layout changed");
        for entry in &record.entries {
            ensure!(leaf(&entry.path), "invalid engine inventory path");
            let p = root.join(&entry.path);
            let meta = std::fs::symlink_metadata(&p)?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    meta.file_attributes() & 0x400 == 0,
                    "engine member is a reparse point"
                );
            }
            if let Some(link) = &entry.symlink {
                ensure!(
                    leaf(link)
                        && expected.contains(link)
                        && meta.file_type().is_symlink()
                        && std::fs::read_link(&p)? == Path::new(link),
                    "engine bundle link changed"
                );
                ensure!(
                    p.canonicalize()?.parent() == Some(root.as_path()),
                    "engine bundle link escaped root"
                );
            } else {
                ensure!(
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && Some(meta.len()) == entry.bytes,
                    "engine bundle file changed"
                );
                use std::io::Read;
                let mut input = std::fs::File::open(&p)?;
                let mut digest = Sha256::new();
                let mut buf = [0u8; 128 * 1024];
                loop {
                    let n = input.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&buf[..n]);
                }
                let hash = hex::encode(digest.finalize());
                ensure!(
                    Some(hash.as_str()) == entry.sha256.as_deref(),
                    "engine bundle SHA-256 mismatch"
                );
            }
        }
        ensure!(
            leaf(&record.executable) && expected.contains(&record.executable),
            "invalid official executable"
        );
        let executable = root.join(&record.executable);
        ensure!(
            !executable.is_symlink() && executable.is_file(),
            "invalid official server executable"
        );
        Ok(Self {
            root,
            executable,
            backend,
            record,
        })
    }
    fn reverify(&self) -> Result<()> {
        Self::verify(&self.root, self.record.clone(), self.backend).map(|_| ())
    }
    pub(crate) fn prepare_process(&self) -> Result<()> {
        #[cfg(windows)]
        contain_windows_process()?;
        if self.backend.is_cuda() {
            ensure!(
                std::env::var_os("CUDA_VISIBLE_DEVICES").is_none()
                    && std::env::var_os("NVIDIA_VISIBLE_DEVICES").is_none_or(|v| v == "all"),
                "external CUDA device selection with visibility filters is not supported"
            );
        }
        if self.backend == install::Backend::Vulkan {
            ensure!(
                std::env::var_os("GGML_VK_VISIBLE_DEVICES").is_none()
                    && std::env::var_os("VK_ICD_FILENAMES").is_none()
                    && std::env::var_os("VK_DRIVER_FILES").is_none()
                    && std::env::var_os("VK_ADD_DRIVER_FILES").is_none()
                    && std::env::var_os("VK_LOADER_DRIVERS_SELECT").is_none()
                    && std::env::var_os("VK_LOADER_DRIVERS_DISABLE").is_none(),
                "external Vulkan device or driver selection overrides are not supported"
            );
        }
        Ok(())
    }

    pub(crate) fn backend_label(&self) -> &'static str {
        self.backend.label()
    }
    /// The pinned executable digest from the fully verified official bundle.
    pub(crate) fn executable_sha256(&self) -> Result<String> {
        self.record
            .entries
            .iter()
            .find(|entry| entry.path == self.record.executable)
            .and_then(|entry| entry.sha256.clone())
            .context("verified executable digest missing")
    }
    fn gpu_device(&self) -> Option<&'static str> {
        self.backend.device()
    }

    /// A configured GPU package is not sufficient: independently enumerate
    /// the selected upstream device before accepting GPU work.
    pub(crate) fn probe_gpu(&self) -> Result<bool> {
        let Some(device) = self.gpu_device() else {
            return Ok(false);
        };
        let mut c = std::process::Command::new(&self.executable);
        c.current_dir(&self.root)
            .env_clear()
            .env("PATH", &self.root)
            .arg("--list-devices")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            let root = std::env::var_os("SystemRoot").context("Windows SystemRoot missing")?;
            c.env("SystemRoot", &root).env("WINDIR", &root);
        }
        let mut child = c.spawn().context("enumerate official GPU devices")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if child.try_wait()?.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("official GPU device enumeration timed out");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let out = child.wait_with_output()?;
        ensure!(
            out.status.success(),
            "official GPU device enumeration failed"
        );
        ensure!(
            out.stdout.len() + out.stderr.len() <= 64 * 1024,
            "unexpected device output"
        );
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let enumerated = if self.backend == install::Backend::Vulkan {
            vulkan_device_enumerated(&String::from_utf8_lossy(&out.stdout))
        } else {
            text.lines().any(|line| line.trim().starts_with("CUDA0:"))
        };
        ensure!(
            enumerated,
            "official GPU package did not enumerate an unambiguous {device}; no CPU fallback"
        );
        Ok(true)
    }
}

/// b13799 prints the device list to stdout, not arbitrary diagnostics.
/// Its Vulkan backend excludes CPU devices by default. Reject software names,
/// missing memory or multi-device ambiguity instead of guessing a device.
fn vulkan_device_enumerated(stdout: &str) -> bool {
    let Some((_, list)) = stdout
        .split_once("Available devices:\n")
        .or_else(|| stdout.split_once("Available devices:\r\n"))
    else {
        return false;
    };
    let mut rows = list.lines().map(str::trim).filter(|row| !row.is_empty());
    let Some(row) = rows.next() else { return false };
    if rows.next().is_some() {
        return false;
    }
    let Some(desc) = row.strip_prefix("Vulkan0: ") else {
        return false;
    };
    let Some((name, mem)) = desc.rsplit_once(" (") else {
        return false;
    };
    let Some((total, free)) = mem
        .strip_suffix(" MiB free)")
        .and_then(|m| m.split_once(" MiB, "))
    else {
        return false;
    };
    let (Ok(total), Ok(free)) = (total.parse::<u64>(), free.parse::<u64>()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    total > 0
        && free > 0
        && free <= total
        && !name.is_empty()
        && ![
            "llvmpipe",
            "lavapipe",
            "swiftshader",
            "software",
            "basic render",
            "warp",
        ]
        .iter()
        .any(|software| lower.contains(software))
}

#[cfg(test)]
#[test]
fn vulkan_probe_rejects_software_ambiguity_and_malformed_output() {
    let good =
        "Available devices:\r\n  Vulkan0: NVIDIA GeForce RTX 3060 (12288 MiB, 11000 MiB free)\r\n";
    assert!(vulkan_device_enumerated(good));
    for bad in [
        "Vulkan0: RTX 3060 (12288 MiB, 12000 MiB free)",
        "Available devices:\n  (none)\n",
        "Available devices:\n  CUDA0: RTX 3060 (12288 MiB, 11000 MiB free)\n",
        "Available devices:\n  Vulkan0: llvmpipe (4096 MiB, 4096 MiB free)\n",
        "Available devices:\n  Vulkan0: Microsoft Basic Render Driver (4096 MiB, 4096 MiB free)\n",
        "Available devices:\n  Vulkan0: AMD GPU (0 MiB, 0 MiB free)\n",
        "Available devices:\n  Vulkan0: AMD GPU (8192 MiB, 8193 MiB free)\n",
        "Available devices:\n  Vulkan0: AMD GPU (8192 MiB, 100 MiB free)\n  Vulkan1: Intel GPU (8192 MiB, 100 MiB free)\n",
    ] {
        assert!(!vulkan_device_enumerated(bad), "{bad}");
    }
}

/// Put the Node process in an unnamed kill-on-close job before any
/// official engine process is started. Every subsequent child inherits it.
/// Keep the unique noninheritable handle until process exit; graceful Node
/// shutdown still explicitly reaps engines first.
#[cfg(windows)]
fn contain_windows_process() -> Result<()> {
    static RESULT: std::sync::OnceLock<std::result::Result<(), String>> =
        std::sync::OnceLock::new();
    let result = RESULT.get_or_init(|| {
        let setup = || -> Result<()> {
            let job = win32job::Job::create()?;
            let mut info = job.query_extended_limit_info()?;
            info.limit_kill_on_job_close();
            job.set_extended_limit_info(&info)?;
            job.assign_current_process()?;
            std::mem::forget(job);
            Ok(())
        };
        setup().map_err(|e| e.to_string())
    });
    result
        .as_ref()
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("cannot establish Windows engine process containment: {e}"))
}

/// Parse only the ephemeral listening port printed by this child; no raw logs
/// (which may contain model paths or other metadata) are returned to clients.
fn listening_port(line: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(line).ok()?;
    let rest = s.split_once("listening on http://")?.1;
    let port = rest
        .strip_prefix("localhost:")
        .or_else(|| rest.strip_prefix("127.0.0.1:"))?;
    let n = port.trim().parse::<u16>().ok()?;
    (n != 0).then_some(n)
}

fn offloaded_layers(line: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(line).ok()?;
    let (counts, rest) = text
        .split_once("offloaded ")?
        .1
        .split_once(" layers to GPU")?;
    if !rest.trim().is_empty() {
        return None;
    }
    let (offloaded, total) = counts.split_once('/')?;
    let n: u32 = offloaded.parse().ok()?;
    let total: u32 = total.parse().ok()?;
    (total > 0 && n <= total).then_some((n, total))
}
// Each pipe is drained independently. Even when the official listener is
// ready, a complete loader log record may still be queued for the reader.
// Wait only for a real record; a reported partial/zero offload never passes.
async fn await_gpu_layer_evidence(layers: &AtomicU64, timeout: Duration) -> Option<(u32, u32)> {
    tokio::time::timeout(timeout, async {
        loop {
            let count = layers.load(Ordering::Acquire);
            if count != 0 {
                return ((count >> 32) as u32, count as u32);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .ok()
}

// In pinned llama.cpp b13799, common/log.cpp maps GGML_LOG_LEVEL_INFO
// (including llama-model.cpp's offloaded N/N record) to LOG_LEVEL_TRACE = 4.
// Server INFO = 3 does NOT include loader INFO. Keep explicit full placement
// and machine-readable, non-colored loader evidence without debug-level logs.
fn explicit_gpu_startup_args(device: &str) -> [&str; 8] {
    [
        "--device",
        device,
        "--fit",
        "off",
        "--log-colors",
        "off",
        "--log-verbosity",
        "4",
    ]
}

fn gpu_layer_evidence_matches(offloaded: Option<(u32, u32)>, gpu_layers: i32) -> bool {
    offloaded.is_some_and(|(n, total)| {
        n > 0
            && (if gpu_layers < 0 {
                n == total
            } else {
                n == (gpu_layers as u32).min(total)
            })
    })
}

async fn drain<R: AsyncRead + Unpin>(mut stream: R, tx: mpsc::Sender<u16>, layers: Arc<AtomicU64>) {
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(512);
    let mut oversized = false;
    loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        for &b in &chunk[..n] {
            if b == b'\n' {
                if !oversized {
                    if let Some((n, total)) = offloaded_layers(&line) {
                        layers.store((u64::from(n) << 32) | u64::from(total), Ordering::Release);
                    }
                    if let Some(port) = listening_port(&line) {
                        let _ = tx.try_send(port);
                    }
                }
                line.clear();
                oversized = false;
            } else if !oversized {
                if line.len() < 4096 {
                    line.push(b)
                } else {
                    line.clear();
                    oversized = true
                }
            }
        }
    }
}

#[cfg(windows)]
fn windows_credential(
    parent: &Path,
    key: &str,
) -> Result<(cigar_windows_ipc::PrivateStorageDirectory, PathBuf)> {
    use std::io::Write;
    let root = cigar_windows_ipc::PrivateStorageDirectory::open(&parent.join("private"), true)
        .context("external engine requires a protected current-owner local NTFS directory")?;
    root.verify()?;
    // The credential API requires the exact canonical parent.
    let key_file = root.path().join("engine.key");
    let mut file = cigar_windows_ipc::create_owner_only_credential_file(&key_file)?;
    writeln!(file, "{key}")?;
    file.sync_all()?;
    Ok((root, key_file))
}

pub(crate) struct ExternalProcess {
    child: Child,
    // Release pinned Windows directory handles before TempDir removes it.
    #[cfg(windows)]
    _private_key_root: cigar_windows_ipc::PrivateStorageDirectory,
    handle_root: tempfile::TempDir,
    base: Url,
    key: String,
    alias: String,
    bos: String,
    vocab_size: u64,
    train_context: u64,
    offloaded: Option<(u32, u32)>,
    client: Client,
}

// The pinned official b13799 /apply-template uses the OAI chat parser.
// Only explicitly requested thinking control is forwarded; absence preserves
// the GGUF template's default. Never strip generated text to simulate it.
fn template_request(messages: Value, enable_thinking: Option<bool>) -> Value {
    let mut body = json!({"messages":messages});
    if let Some(enabled) = enable_thinking {
        body["chat_template_kwargs"] = json!({"enable_thinking":enabled});
    }
    body
}

impl ExternalProcess {
    #[cfg(all(test, unix))]
    pub(crate) fn synthetic_loopback_fixture(base: Url) -> Result<Self> {
        ensure!(
            base.host_str() == Some("127.0.0.1"),
            "test fixture must be loopback"
        );
        let child = Command::new("sleep").arg("60").kill_on_drop(true).spawn()?;
        Ok(Self {
            child,
            handle_root: tempfile::tempdir()?,
            base,
            key: "synthetic-test-only".to_owned(),
            alias: "fixture".to_owned(),
            bos: String::new(),
            vocab_size: 1000,
            train_context: 1024,
            offloaded: None,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()?,
        })
    }

    #[cfg(test)]
    pub(crate) async fn start_cpu(
        bundle: &VerifiedBundle,
        model: &Path,
        embed: bool,
        threads: u32,
        ctx: u32,
    ) -> Result<Self> {
        Self::start_options(bundle, model, embed, threads, ctx, ctx.min(512), "mean", 0).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_options(
        bundle: &VerifiedBundle,
        model: &Path,
        embed: bool,
        threads: u32,
        ctx: u32,
        batch: u32,
        pooling: &str,
        gpu_layers: i32,
    ) -> Result<Self> {
        ensure!(
            model.is_absolute() && model.is_file(),
            "model path must be a verified local file"
        );
        ensure!(
            (1..=256).contains(&threads) && (32..=32768).contains(&ctx),
            "invalid external model settings"
        );
        bundle.reverify()?;
        let device = bundle.gpu_device();
        let use_gpu = device.is_some() && gpu_layers != 0;
        ensure!(
            device.is_some() || gpu_layers <= 0,
            "GPU requested with CPU engine"
        );
        let model = model.canonicalize()?;
        let handle_root = tempfile::tempdir().context("create private engine directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(handle_root.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("cannot create local engine credential"))?;
        let key = hex::encode(random);
        #[cfg(not(windows))]
        let key_file = handle_root.path().join("engine.key");
        #[cfg(windows)]
        let (private_key_root, key_file) = windows_credential(handle_root.path(), &key)?;
        #[cfg(not(windows))]
        let opts = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts
        };
        #[cfg(not(windows))]
        use std::io::Write;
        #[cfg(not(windows))]
        writeln!(opts.open(&key_file)?, "{key}")?;
        let alias = format!("burncloud-{}", hex::encode(&random[..12]));
        #[cfg(all(target_os = "linux", not(test)))]
        let mut command = {
            let mut c = Command::new(std::env::current_exe()?);
            c.arg("__external-engine-child")
                .arg(rustix::process::getpid().as_raw_pid().to_string())
                .arg(&bundle.executable);
            c
        };
        #[cfg(any(not(target_os = "linux"), test))]
        let mut command = Command::new(&bundle.executable);
        command
            .current_dir(&bundle.root)
            .env_clear()
            .env("PATH", &bundle.root)
            .env("HOME", handle_root.path())
            .env("TMPDIR", handle_root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .arg("--model")
            .arg(&model)
            .args(["--host", "127.0.0.1", "--port", "0", "--api-key-file"])
            .arg(&key_file)
            .arg("--n-gpu-layers")
            .arg(if use_gpu {
                if gpu_layers < 0 {
                    "all".to_owned()
                } else {
                    gpu_layers.to_string()
                }
            } else {
                "0".to_owned()
            })
            .arg("--threads")
            .arg(threads.to_string())
            .arg("--ctx-size")
            .arg(ctx.to_string())
            .arg("--batch-size")
            .arg(if embed { ctx.min(8192) } else { batch.min(ctx) }.to_string())
            .arg("--ubatch-size")
            .arg(if embed { ctx.min(8192) } else { batch.min(ctx) }.to_string())
            .args([
                "--parallel",
                "1",
                "--no-ui",
                "--no-context-shift",
                "--alias",
            ])
            .arg(&alias);
        #[cfg(windows)]
        {
            let system_root =
                std::env::var_os("SystemRoot").context("Windows SystemRoot missing")?;
            command
                .env("SystemRoot", &system_root)
                .env("WINDIR", &system_root)
                .env("TEMP", handle_root.path())
                .env("TMP", handle_root.path());
        }
        if let Some(device) = device.filter(|_| use_gpu) {
            // An explicit offload request is not an auto-fit request. The pinned
            // upstream can otherwise perform a memory-fit dry run and adjust
            // settings; only the actual model load should provide evidence.
            command.args(explicit_gpu_startup_args(device));
        } else if device.is_some() {
            command.args(["--device", "none", "--no-kv-offload", "--no-op-offload"]);
        }
        if embed {
            ensure!(
                matches!(pooling, "mean" | "cls" | "last"),
                "unsupported embedding pooling"
            );
            command.args(["--embedding", "--pooling", pooling]);
        }
        let mut child = command
            .spawn()
            .context("start official external llama-server")
            .context(crate::diagnostics::EngineStartStage::Spawn)?;
        let (tx, mut rx) = mpsc::channel(4);
        let layers = Arc::new(AtomicU64::new(0));
        tokio::spawn(drain(
            child.stdout.take().context("engine stdout")?,
            tx.clone(),
            layers.clone(),
        ));
        tokio::spawn(drain(
            child.stderr.take().context("engine stderr")?,
            tx,
            layers.clone(),
        ));
        let port = tokio::time::timeout(Duration::from_secs(90), rx.recv())
            .await
            .context("official engine readiness timeout")
            .context(crate::diagnostics::EngineStartStage::Readiness)?
            .context("official engine exited without port")
            .context(crate::diagnostics::EngineStartStage::Readiness)?;
        if child.try_wait()?.is_some() {
            return Err(anyhow::anyhow!("official engine exited during readiness")
                .context(crate::diagnostics::EngineStartStage::Readiness));
        }
        let offloaded = if use_gpu {
            // The listener and loader evidence can arrive via different
            // pipes. Do not mistake scheduling order for zero GPU layers.
            let evidence = await_gpu_layer_evidence(&layers, Duration::from_secs(3)).await;
            ensure!(
                child.try_wait()?.is_none(),
                "official engine exited during GPU evidence collection"
            );
            let observed = evidence
                .map(|(n, total)| format!("{n}/{total}"))
                .unwrap_or_else(|| "missing".into());
            if !gpu_layer_evidence_matches(evidence, gpu_layers) {
                return Err(anyhow::anyhow!(
                    "GPU execution refused: official model loader did not prove requested GPU offload (observed {observed}; requested {gpu_layers})"
                ).context(crate::diagnostics::EngineStartStage::Offload));
            }
            evidence
        } else {
            let count = layers.load(Ordering::Acquire);
            let evidence = (count != 0).then_some(((count >> 32) as u32, count as u32));
            ensure!(
                evidence.is_none_or(|(n, _)| n == 0),
                "unexpected GPU offload for CPU request"
            );
            evidence
        };
        let base = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(120))
            .build()?;
        let mut this = Self {
            child,
            #[cfg(windows)]
            _private_key_root: private_key_root,
            handle_root,
            base,
            key,
            alias,
            bos: String::new(),
            vocab_size: 0,
            train_context: 0,
            offloaded,
            client,
        };
        let health = this.call("health", None).await?;
        ensure!(health["status"] == "ok", "official engine not healthy");
        let props = this.call("props", None).await?;
        let actual = props["model_path"]
            .as_str()
            .context("engine did not report loaded path")?;
        ensure!(
            Path::new(actual).canonicalize()? == model && props["model_alias"] == this.alias,
            "external engine loaded a different model"
        );
        this.bos = props["bos_token"].as_str().unwrap_or_default().to_owned();
        let metadata = this.call("v1/models", None).await?;
        let entries = metadata["data"]
            .as_array()
            .context("engine models metadata missing")?;
        ensure!(
            entries.len() == 1 && entries[0]["id"] == this.alias,
            "unexpected external model identity"
        );
        this.vocab_size = entries[0]["meta"]["n_vocab"]
            .as_u64()
            .filter(|v| *v > 0 && *v <= i32::MAX as u64)
            .context("engine vocab missing")?;
        this.train_context = entries[0]["meta"]["n_ctx_train"]
            .as_u64()
            .filter(|v| *v > 0)
            .context("engine context missing")?;
        // Authentication is independently tested before client inputs.
        let unauth = this.client.get(this.base.join("v1/models")?).send().await?;
        ensure!(
            matches!(
                unauth.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "external engine authentication not enforced"
        );
        ensure!(
            this.child.try_wait()?.is_none(),
            "external engine exited during verification"
        );
        Ok(this)
    }

    pub(crate) fn gpu_layers(&self) -> Option<(u32, u32)> {
        self.offloaded
    }
    pub(crate) async fn call(&mut self, path: &str, body: Option<Value>) -> Result<Value> {
        ensure!(
            matches!(
                path,
                "health"
                    | "props"
                    | "v1/models"
                    | "v1/embeddings"
                    | "v1/chat/completions"
                    | "completion"
                    | "apply-template"
                    | "tokenize"
                    | "detokenize"
            ),
            "unsupported engine endpoint"
        );
        ensure!(self.child.try_wait()?.is_none(), "official engine exited");
        let url = self.base.join(path)?;
        let req = if let Some(body) = body {
            self.client.post(url).json(&body)
        } else {
            self.client.get(url)
        };
        let mut resp = req
            .bearer_auth(&self.key)
            .send()
            .await
            .context("official engine request failed")?;
        ensure!(
            resp.status() == StatusCode::OK,
            "official engine request failed with HTTP {}",
            resp.status()
        );
        ensure!(
            resp.content_length()
                .is_none_or(|n| n <= RESPONSE_LIMIT as u64),
            "official engine response too large"
        );
        let mut data = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            ensure!(
                data.len()
                    .checked_add(chunk.len())
                    .is_some_and(|n| n <= RESPONSE_LIMIT),
                "official engine response too large"
            );
            data.extend_from_slice(&chunk);
        }
        ensure!(self.child.try_wait()?.is_none(), "official engine exited");
        let value: Value =
            serde_json::from_slice(&data).context("malformed official engine reply")?;
        ensure!(
            value.is_object() && value.get("error").is_none(),
            "invalid official engine reply"
        );
        Ok(value)
    }

    pub(crate) fn alive(&mut self) -> bool {
        self.child.try_wait().is_ok_and(|s| s.is_none())
    }

    pub(crate) fn valid_token(&self, token: u64) -> bool {
        token < self.vocab_size
    }

    pub(crate) fn train_context(&self) -> u64 {
        self.train_context
    }

    pub(crate) async fn tokenize(
        &mut self,
        text: &str,
        special: bool,
        parse_special: bool,
    ) -> Result<Vec<u64>> {
        let result = self
            .call(
                "tokenize",
                Some(json!({"content":text,"add_special":special,"parse_special":parse_special})),
            )
            .await?;
        let vals = result["tokens"]
            .as_array()
            .context("engine tokenizer missing tokens")?;
        vals.iter()
            .map(|v| {
                v.as_u64()
                    .filter(|n| self.valid_token(*n))
                    .context("invalid engine token")
            })
            .collect()
    }

    pub(crate) async fn template(
        &mut self,
        messages: Value,
        enable_thinking: Option<bool>,
    ) -> Result<String> {
        let result = self
            .call(
                "apply-template",
                Some(template_request(messages, enable_thinking)),
            )
            .await?;
        Ok(result["prompt"]
            .as_str()
            .context("engine template missing prompt")?
            .to_owned())
    }

    pub(crate) fn prompt_has_bos(&self, text: &str) -> bool {
        !self.bos.is_empty() && text.starts_with(&self.bos)
    }

    pub(crate) async fn embedding_tokens(&mut self, inputs: &[Vec<u64>]) -> Result<Value> {
        ensure!(
            !inputs.is_empty() && inputs.len() <= 256,
            "invalid embedding batch"
        );
        let alias = self.alias.clone();
        self.call(
            "v1/embeddings",
            Some(json!({"model":alias,"input":inputs,"encoding_format":"float"})),
        )
        .await
    }

    /// The official native completion endpoint emits bounded SSE records with
    /// generated token IDs and a single terminal metrics record.
    pub(crate) async fn completion_stream(
        &mut self,
        body: Value,
        mut visit: impl FnMut(&Value) -> Result<()>,
    ) -> Result<Value> {
        ensure!(self.alive(), "official engine exited");
        let mut response = self
            .client
            .post(self.base.join("completion")?)
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await?;
        ensure!(
            response.status() == StatusCode::OK,
            "official completion request failed with HTTP {}",
            response.status()
        );
        let mut pending = Vec::new();
        let mut total = 0usize;
        let mut terminal = None;
        while let Some(chunk) = response.chunk().await? {
            total = total
                .checked_add(chunk.len())
                .context("official completion response overflow")?;
            ensure!(
                total <= RESPONSE_LIMIT,
                "official completion response too large"
            );
            for part in chunk.split_inclusive(|b| *b == b'\n') {
                ensure!(
                    pending.len() + part.len() <= 1024 * 1024,
                    "official completion record too large"
                );
                pending.extend_from_slice(part);
                if pending.ends_with(b"\n") {
                    let line = std::str::from_utf8(&pending)?.trim();
                    if !line.is_empty() {
                        let data = line
                            .strip_prefix("data: ")
                            .context("malformed official completion event")?;
                        ensure!(
                            terminal.is_none(),
                            "unexpected event after official completion terminal"
                        );
                        let v: Value = serde_json::from_str(data)?;
                        ensure!(
                            v.is_object() && v.get("error").is_none(),
                            "official engine completion failed"
                        );
                        visit(&v)?;
                        if v["stop"] == true {
                            terminal = Some(v);
                        } else {
                            ensure!(
                                v["stop"] == false,
                                "official completion missing stop status"
                            );
                        }
                    }
                    pending.clear();
                }
            }
        }
        ensure!(
            pending.iter().all(u8::is_ascii_whitespace),
            "truncated official completion record"
        );
        ensure!(self.alive(), "official engine exited");
        terminal.context("official completion missing terminal metrics")
    }

    #[cfg(test)]
    pub(crate) async fn embeddings(&mut self, inputs: &[String]) -> Result<Value> {
        ensure!(
            !inputs.is_empty()
                && inputs.len() <= 128
                && inputs.iter().map(String::len).sum::<usize>() <= 4 * 1024 * 1024,
            "invalid embedding inputs"
        );
        let alias = self.alias.clone();
        self.call(
            "v1/embeddings",
            Some(json!({"model":alias,"input":inputs,"encoding_format":"float"})),
        )
        .await
    }

    pub(crate) async fn stop(mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill().await?;
        }
        let _ = self.child.wait().await?;
        // The private API-key directory is removed when this instance drops.
        let _ = &self.handle_root;
        Ok(())
    }
}

/// Linux-only same-binary wrapper. Set the kernel death signal after spawn,
/// close the parent-exit race, then replace this process with llama-server.
/// This uses only safe Rust APIs; no post-fork closure or native build.
#[cfg(target_os = "linux")]
pub(crate) fn exec_child(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let parent: i32 = args
        .next()
        .context("missing engine parent")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("invalid parent"))?
        .parse()?;
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    ensure!(
        rustix::process::getppid().map(|p| p.as_raw_pid()) == Some(parent),
        "engine parent exited"
    );
    let exe = PathBuf::from(args.next().context("missing engine executable")?);
    ensure!(
        exe.is_absolute() && exe.file_name().is_some_and(|x| x == "llama-server"),
        "invalid engine executable"
    );
    Err(std::process::Command::new(exe).args(args).exec().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn official_template_receives_explicit_non_thinking_boolean_only() {
        let messages = json!([{"role":"user","content":"What is 7 times 8?"}]);
        assert_eq!(
            template_request(messages.clone(), None),
            json!({"messages":messages})
        );
        assert_eq!(
            template_request(messages.clone(), Some(false)),
            json!({"messages":messages,"chat_template_kwargs":{"enable_thinking":false}})
        );
        assert_eq!(
            template_request(messages.clone(), Some(true)),
            json!({"messages":messages,"chat_template_kwargs":{"enable_thinking":true}})
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_key_uses_canonical_protected_parent() -> Result<()> {
        use std::io::Read;
        let temp = tempfile::tempdir()?;
        let original = temp.path().to_owned();
        let key = "a".repeat(64);
        let (root, path) = windows_credential(temp.path(), &key)?;
        assert_eq!(path.parent(), Some(root.path()));
        root.verify()?;
        let mut credential = cigar_windows_ipc::open_owner_only_credential_file(&path)?;
        let mut observed = String::new();
        credential.read_to_string(&mut observed)?;
        assert_eq!(observed, format!("{key}\n"));
        drop(credential);
        drop(root);
        drop(temp);
        assert!(!original.exists(), "credential folder was not cleaned");
        Ok(())
    }
    #[test]
    fn port_parser_is_loopback_and_nonzero() {
        assert_eq!(
            listening_port(b"0.00.073.232 I srv server_on_li: listening on http://localhost:46797"),
            Some(46797)
        );
        for bad in [
            b"listening on http://0.0.0.0:1234".as_slice(),
            b"listening on http://localhost:0",
            b"listening on http://localhost:65536",
            b"listening on http://localhost:1234/evil",
        ] {
            assert!(listening_port(bad).is_none())
        }
    }
    #[test]
    fn strict_gpu_offload_parser() {
        assert_eq!(
            offloaded_layers(b"0.12 I llama_model_load: offloaded 33/33 layers to GPU"),
            Some((33, 33))
        );
        assert_eq!(
            offloaded_layers(b"llama_model_load: offloaded 0/33 layers to GPU"),
            Some((0, 33))
        );
        for bad in [
            b"offloaded 34/33 layers to GPU".as_slice(),
            b"offloaded 0/0 layers to GPU",
            b"offloaded 4/33 layers to GPU bogus",
            b"offloading 32 repeating layers to GPU",
        ] {
            assert!(offloaded_layers(bad).is_none());
        }
    }
    #[tokio::test]
    async fn gpu_evidence_waits_for_delayed_loader_pipe_and_fails_closed() {
        // Physical RTX3060 direct b13799 trace: verbosity 3 emitted server
        // readiness, but no loader line at all despite real dedicated VRAM.
        // Keep the actual upstream GGML INFO mapping (= TRACE 4).
        assert_eq!(
            explicit_gpu_startup_args("CUDA0"),
            [
                "--device",
                "CUDA0",
                "--fit",
                "off",
                "--log-colors",
                "off",
                "--log-verbosity",
                "4",
            ]
        );
        assert_eq!(
            offloaded_layers(b"0.00.423.344 I srv  server_run_i: model loaded"),
            None
        );
        assert_eq!(
            offloaded_layers(b"0.00.200.000 I load_tensors: offloaded 31/31 layers to GPU"),
            Some((31, 31))
        );
        let layers = Arc::new(AtomicU64::new(0));
        let backing = layers.clone();
        let (tx, mut rx) = mpsc::channel(4);
        let (mut listener_writer, listener_reader) = tokio::io::duplex(4096);
        let (mut loader_writer, loader_reader) = tokio::io::duplex(4096);
        tokio::spawn(drain(listener_reader, tx.clone(), backing.clone()));
        tokio::spawn(drain(loader_reader, tx, backing));
        use tokio::io::AsyncWriteExt;
        listener_writer
            .write_all(b"server_on_listening: listening on http://127.0.0.1:4567\n")
            .await
            .unwrap();
        assert_eq!(rx.recv().await, Some(4567));
        assert_eq!(layers.load(Ordering::Acquire), 0);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            loader_writer
                .write_all(b"load_tensors: offloaded 31/31 layers to GPU\r\n")
                .await
                .unwrap();
        });
        let observed = await_gpu_layer_evidence(&layers, Duration::from_secs(1)).await;
        assert_eq!(observed, Some((31, 31)));
        assert!(gpu_layer_evidence_matches(observed, -1));
        assert!(gpu_layer_evidence_matches(observed, 31));
        assert!(!gpu_layer_evidence_matches(Some((30, 31)), -1));
        assert!(!gpu_layer_evidence_matches(Some((0, 31)), -1));
        assert!(!gpu_layer_evidence_matches(None, -1));
        assert!(gpu_layer_evidence_matches(Some((3, 31)), 3));
        assert!(!gpu_layer_evidence_matches(Some((2, 31)), 3));
        let absent = AtomicU64::new(0);
        assert_eq!(
            await_gpu_layer_evidence(&absent, Duration::from_millis(30)).await,
            None
        );
    }
    #[tokio::test]
    #[ignore = "requires individually verified official b13799 Linux CPU bundle and MiniLM GGUF; no build"]
    async fn actual_official_engine_two_embeddings_and_cleanup() -> Result<()> {
        let bundle = VerifiedBundle::linux_cpu(Path::new(&std::env::var(
            "BURNCLOUD_TEST_OFFICIAL_BUNDLE",
        )?))?;
        let model = PathBuf::from(std::env::var("BURNCLOUD_TEST_OFFICIAL_EMBED")?);
        let hash = hex::encode(Sha256::digest(std::fs::read(&model)?));
        ensure!(
            hash == "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662",
            "wrong real fixture"
        );
        let mut engine = ExternalProcess::start_cpu(&bundle, &model, true, 2, 512).await?;
        let r = engine
            .embeddings(&["hello world".into(), "BurnCloud engine integration".into()])
            .await?;
        let data = r["data"].as_array().context("missing embeddings")?;
        assert_eq!(data.len(), 2);
        assert!(data.iter().all(|v| v["embedding"].as_array().is_some_and(
            |a| a.len() == 384 && a.iter().all(|x| x.as_f64().is_some_and(f64::is_finite))
        )));
        let auth_port = engine.base.clone();
        engine.stop().await?;
        assert!(Client::new().get(auth_port).send().await.is_err());
        Ok(())
    }
}
