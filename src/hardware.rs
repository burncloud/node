//! Read-only local hardware observation and conservative starter-model planning.
//! Reports are estimates, not proof that a model fits or actually uses a GPU.
//! Never download or load a model from this module.
use serde::Serialize;
use std::{path::Path, time::Duration};
use tokio::io::AsyncReadExt;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gpu {
    pub index: u32,
    pub name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub compute_capability: String,
    pub driver: String,
    pub mig_mode: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Compute {
    #[serde(rename = "cpu")]
    Cpu,
    #[serde(rename = "gpu-estimate")]
    GpuEstimate,
    #[serde(rename = "none")]
    None,
}

#[derive(Debug, Serialize)]
pub struct Hardware {
    pub os: &'static str,
    pub architecture: &'static str,
    pub logical_cpus: Option<usize>,
    pub inference_build: bool,
    pub cpu_preflight: Option<bool>,
    pub gpu_offload_supported: Option<bool>,
    /// Legacy field; no CUDA targets are compiled into the Rust control plane.
    pub cuda_build_targets: Option<Vec<&'static str>>,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub cgroup_headroom_bytes: Option<u64>,
    pub cgroup_memory_observation: &'static str,
    pub gpu_observation: &'static str,
    pub gpu_visibility_filtered: bool,
    pub gpus: Vec<Gpu>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub id: &'static str,
    pub model: &'static str,
    pub purpose: &'static str,
    pub parameter_size: &'static str,
    pub quantization: &'static str,
    pub bytes: u64,
    pub sha256: &'static str,
    pub min_host_headroom_bytes: u64,
    pub min_gpu_headroom_bytes: u64,
    pub gpu_required: bool,
    pub source_revision: Option<&'static str>,
    pub source_file: Option<&'static str>,
    #[serde(skip)]
    pub registry_path: Option<&'static str>,
}

// The initial catalog is intentionally small: these exact GGUF weights are
// the existing real chat and embedding acceptance fixtures. No arbitrary
// registry/model metadata is used to guess what fits or to fetch anything.
pub const PROFILES: [Profile; 3] = [
    Profile {
        id: "chat-small",
        model: "burncloud-smollm2:135m",
        purpose: "chat",
        parameter_size: "135M",
        quantization: "F16",
        bytes: 270_885_952,
        sha256: "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57",
        min_host_headroom_bytes: 2 * GIB,
        min_gpu_headroom_bytes: 2 * GIB,
        gpu_required: false,
        source_revision: None,
        source_file: None,
        registry_path: Some("smollm2"),
    },
    Profile {
        id: "embedding-small",
        model: "burncloud-minilm:latest",
        purpose: "embedding",
        parameter_size: "22.57M",
        quantization: "F16",
        bytes: 45_949_216,
        sha256: "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662",
        min_host_headroom_bytes: GIB,
        min_gpu_headroom_bytes: GIB,
        gpu_required: false,
        source_revision: None,
        source_file: None,
        registry_path: Some("all-minilm"),
    },
    // v1.5 fixed physical sample. Its source revision is descriptive
    // identity, NOT an executable download URL. Cold acquisition requires an
    // explicitly authorized P2P path, never a hidden upstream fallback.
    Profile {
        id: "qwen3-4b",
        model: "burncloud-qwen3:4b-q4km",
        purpose: "chat",
        parameter_size: "4B",
        quantization: "Q4_K_M",
        bytes: 2_497_280_256,
        sha256: "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5",
        min_host_headroom_bytes: 4 * GIB,
        min_gpu_headroom_bytes: 6 * GIB,
        gpu_required: true,
        source_revision: Some("bc640142c66e1fdd12af0bd68f40445458f3869b"),
        source_file: Some("Qwen3-4B-Q4_K_M.gguf"),
        registry_path: None,
    },
];

pub fn profile(id: &str) -> Option<Profile> {
    PROFILES.into_iter().find(|profile| profile.id == id)
}

impl Profile {
    pub fn digest(self) -> String {
        format!("sha256:{}", self.sha256)
    }
    pub fn url(self) -> Option<String> {
        self.registry_path.map(|path| {
            format!(
                "https://registry.ollama.ai/v2/library/{path}/blobs/sha256:{}",
                self.sha256
            )
        })
    }
}

#[derive(Debug, Serialize)]
pub struct Recommendation {
    #[serde(flatten)]
    pub profile: Profile,
    pub compute: Compute,
    pub cpu_eligible: bool,
    pub gpu_eligible: bool,
    pub download_url: Option<String>,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_deployment_preview: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub hardware: Hardware,
    pub profiles: Vec<Recommendation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub official_engine_plan: Option<serde_json::Value>,
    pub scope: &'static str,
}

/// Available memory is a host observation, not a reservation. A visible,
/// finite cgroup constraint can only reduce the observed headroom.
#[cfg(target_os = "linux")]
fn memory_info(text: &str) -> (Option<u64>, Option<u64>) {
    let get = |key: &str| {
        let mut values = text.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let mut fields = value.split_whitespace();
        let kib = fields.next()?.parse::<u64>().ok()?;
        if fields.next()? != "kB" || fields.next().is_some() {
            return None;
        }
        kib.checked_mul(1024)
    };
    let total = get("MemTotal:");
    let available = get("MemAvailable:").filter(|n| total.is_some_and(|t| *n <= t));
    (total, available)
}

#[cfg(target_os = "linux")]
fn cgroup_path(text: &str) -> Option<std::path::PathBuf> {
    use std::path::Component;
    let mut lines = text.lines().filter_map(|line| line.strip_prefix("0::"));
    let path = Path::new(lines.next()?);
    if lines.next().is_some() || !path.is_absolute() {
        return None;
    }
    let mut result = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(p) => result.push(p),
            _ => return None,
        }
    }
    Some(result)
}

#[cfg(target_os = "linux")]
fn cgroup_headroom(root: &Path, relative: &Path) -> Option<u64> {
    let initial = root.join(relative);
    // No invented constraint if the visible mount does not correspond to the
    // process's cgroup. Check each visible ancestor for tighter finite limits.
    if !initial.is_dir() {
        return None;
    }
    let mut remaining = None;
    for directory in initial.ancestors() {
        if !directory.starts_with(root) {
            break;
        }
        let limit = std::fs::read_to_string(directory.join("memory.max")).ok();
        let usage = std::fs::read_to_string(directory.join("memory.current")).ok();
        if let Some((limit, usage)) = limit
            .as_deref()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .zip(usage.as_deref().and_then(|v| v.trim().parse::<u64>().ok()))
        {
            let available = limit.saturating_sub(usage);
            remaining = Some(remaining.map_or(available, |v: u64| v.min(available)));
        }
    }
    remaining
}

fn parse_gpus(text: &str) -> Option<Vec<Gpu>> {
    let mut devices = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split(',').map(str::trim).collect();
        let [index, name, total, free, cc, driver, mig] = fields.as_slice() else {
            return None;
        };
        let index = index.parse::<u32>().ok()?;
        let total = total.parse::<u64>().ok()?.checked_mul(MIB)?;
        let free = free.parse::<u64>().ok()?.checked_mul(MIB)?;
        if total == 0
            || free > total
            || name.is_empty()
            || name.len() > 128
            || cc.len() > 16
            || driver.len() > 32
            || mig.len() > 32
            || devices.iter().any(|g: &Gpu| g.index == index)
            || devices.len() >= 64
        {
            return None;
        }
        devices.push(Gpu {
            index,
            name: (*name).into(),
            total_bytes: total,
            free_bytes: free,
            compute_capability: (*cc).into(),
            driver: (*driver).into(),
            mig_mode: (*mig).into(),
        });
    }
    Some(devices)
}

#[cfg(windows)]
const NVIDIA_TOOLS: &[&str] = &[
    r"C:\Windows\System32\nvidia-smi.exe",
    r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe",
];
#[cfg(not(windows))]
const NVIDIA_TOOLS: &[&str] = &[
    "/usr/bin/nvidia-smi",
    "/usr/local/bin/nvidia-smi",
    "/usr/local/nvidia/bin/nvidia-smi",
];

// The NVIDIA command has fixed executable paths, fixed arguments, no stdin and a
// scrubbed process environment. Never invoke a user-supplied PATH or shell.
async fn bounded_probe(tool: &str, args: &[&str], limit: u64, seconds: u64) -> Option<String> {
    tokio::time::timeout(Duration::from_secs(seconds), async {
        let mut command = tokio::process::Command::new(tool);
        command.args(args).env_clear();
        #[cfg(windows)]
        command
            .env("SystemRoot", r"C:\Windows")
            .env("WINDIR", r"C:\Windows")
            .env("PATH", r"C:\Windows\System32");
        #[cfg(not(windows))]
        command.env("PATH", "/usr/bin:/bin").env("LC_ALL", "C");
        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut out = Vec::new();
        child
            .stdout
            .take()?
            .take(limit + 1)
            .read_to_end(&mut out)
            .await
            .ok()?;
        if u64::try_from(out.len()).ok()? > limit || !child.wait().await.ok()?.success() {
            return None;
        }
        String::from_utf8(out).ok()
    })
    .await
    .ok()
    .flatten()
}

#[cfg(any(windows, test))]
fn validated_windows_memory(total: u64, available: u64) -> Option<(u64, u64)> {
    // A failed native observation starts from zero; never invent capacity.
    // Zero available memory is legitimate, unlike zero total memory.
    (total > 0 && available <= total).then_some((total, available))
}

#[cfg(windows)]
fn windows_memory() -> Option<(u64, u64)> {
    // The pinned sysinfo implementation calls GlobalMemoryStatusEx directly.
    // Only refresh physical RAM; no subprocess, CIM/WMI, swap, process list,
    // registry, networking, or other hardware survey. Values are bytes.
    let mut system = sysinfo::System::new();
    system.refresh_memory_specifics(sysinfo::MemoryRefreshKind::nothing().with_ram());
    validated_windows_memory(system.total_memory(), system.available_memory())
}

async fn nvidia_gpus() -> (&'static str, Vec<Gpu>) {
    // Bound concurrent local hardware probes, even if multiple browser tabs
    // refresh simultaneously. A busy probe is unknown, not GPU capacity zero.
    static PROBE_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(_permit) = PROBE_GATE.try_acquire() else {
        return ("nvidia-smi-probe-busy", vec![]);
    };
    // Do not evaluate arbitrary shell commands or a user-provided executable
    // path. Missing drivers/tools are reported as unknown, never fake zero.
    let Some(tool) = NVIDIA_TOOLS
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())
    else {
        return ("nvidia-smi-unavailable", vec![]);
    };
    let result = bounded_probe(tool, &[
        "--query-gpu=index,name,memory.total,memory.free,compute_cap,driver_version,mig.mode.current",
        "--format=csv,noheader,nounits",
    ], 65_536, 3).await.as_deref().and_then(parse_gpus);
    match result {
        Some(gpus) => ("nvidia-smi-observed", gpus),
        _ => ("nvidia-smi-unavailable-or-invalid", vec![]),
    }
}

/// A sample for the native CUDA0 single-device Worker only. Missing,
/// filtered, duplicate, multi-device or malformed telemetry is unknown, not
/// a safe zero. No driver setting, power limit or executable is modified.
#[cfg(feature = "inference")]
pub(crate) async fn cuda_thermal_celsius() -> Option<u8> {
    if std::env::var_os("CUDA_VISIBLE_DEVICES").is_some()
        || std::env::var_os("NVIDIA_VISIBLE_DEVICES").is_some_and(|v| v != "all")
    {
        return None;
    }
    let tool = NVIDIA_TOOLS
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())?;
    let output = bounded_probe(
        tool,
        &[
            "--query-gpu=index,temperature.gpu",
            "--format=csv,noheader,nounits",
        ],
        4096,
        3,
    )
    .await?;
    parse_cuda_temperature(&output)
}

#[cfg(any(feature = "inference", test))]
fn parse_cuda_temperature(text: &str) -> Option<u8> {
    let mut lines = text.lines();
    let (index, degrees) = lines.next()?.split_once(',')?;
    if index.trim() != "0" || lines.next().is_some() {
        return None;
    }
    let degrees = degrees.trim();
    let (whole, fractional) = match degrees.split_once('.') {
        Some((whole, fractional))
            if !fractional.is_empty() && fractional.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (whole, fractional.bytes().any(|b| b != b'0'))
        }
        Some(_) => return None,
        None => (degrees, false),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole
        .parse::<u8>()
        .ok()?
        .checked_add(u8::from(fractional))
        .filter(|n| *n <= 120)
}

#[cfg(test)]
#[test]
fn thermal_probe_requires_exactly_one_native_gpu_zero() {
    assert_eq!(parse_cuda_temperature("0, 79\r\n"), Some(79));
    assert_eq!(parse_cuda_temperature("0, 0\n"), Some(0));
    assert_eq!(parse_cuda_temperature("0, 36.00\r\n"), Some(36));
    assert_eq!(parse_cuda_temperature("0, 0.00"), Some(0));
    assert_eq!(parse_cuda_temperature("0, 0.01"), Some(1));
    assert_eq!(parse_cuda_temperature("0, 74.99"), Some(75));
    assert_eq!(parse_cuda_temperature("0, 79.00"), Some(79));
    assert_eq!(parse_cuda_temperature("0, 79.01"), Some(80));
    assert_eq!(parse_cuda_temperature("0, 80.000000000000000001"), Some(81));
    assert_eq!(parse_cuda_temperature("0, 119.99"), Some(120));
    assert_eq!(parse_cuda_temperature("0, 120.00"), Some(120));
    for raw in [
        "",
        "0, N/A",
        "1, 60",
        "0, 50\n1, 55",
        "0, 50\n0, 51",
        "0, -1",
        "0, +2",
        "0, 121",
        "0, 37, 42",
        "0, 120.01",
        "0, 255.01",
        "0, 36.",
        "0, .36",
        "0, 36.00.0",
        "0, -0.01",
        "0, +36.00",
        "0, 3.6e1",
        "0, NaN",
        "0, inf",
        "0, 36. 00",
        "0, 36.00, 19.73",
        "0, 30\n\n",
    ] {
        assert_eq!(parse_cuda_temperature(raw), None, "{raw}");
    }
}

#[cfg(all(test, feature = "inference"))]
#[test]
fn fractional_thermal_probe_never_weakens_owner_intake_limit() {
    use crate::worker_thermal::Guard;
    use std::time::Instant;

    let guard = Guard::new(80);
    let now = Instant::now();
    guard.begin(1, 50).unwrap();
    assert!(guard.record(1, parse_cuda_temperature("0, 36.00"), now));
    assert!(guard.permits(1, now));
    assert!(guard.record(1, parse_cuda_temperature("0, 49.00"), now));
    assert!(!guard.record(1, parse_cuda_temperature("0, 49.01"), now));
    assert!(!guard.permits(1, now));
    assert_eq!(guard.observation(now)["temperature_c"], 50);
    assert_eq!(guard.observation(now)["state"], "hot");
    assert!(!guard.record(1, parse_cuda_temperature("0, 36.00"), now));
    guard.begin(2, 80).unwrap();
    assert!(!guard.record(2, parse_cuda_temperature("0, 80.00"), now));
    assert!(!guard.permits(2, now));
    guard.begin(3, 80).unwrap();
    assert!(!guard.record(3, parse_cuda_temperature("0, 120.01"), now));
    assert_eq!(guard.observation(now)["state"], "unavailable");
}

fn supported_device(gpu: &Gpu) -> bool {
    let mig = gpu.mig_mode.to_ascii_lowercase();
    let mig = mig.trim_matches(['[', ']']);
    let mig_ok = mig == "disabled"
        || (matches!(gpu.compute_capability.as_str(), "8.6" | "8.9" | "12.0")
            && matches!(mig, "n/a" | "not supported"));
    // This is a conservative planning filter, not a compiled architecture claim.
    matches!(
        gpu.compute_capability.as_str(),
        "8.6" | "8.9" | "10.0" | "10.3" | "12.0"
    ) && mig_ok
        && gpu.index == 0
}

fn supported_gpu(gpu: &Gpu, profile: Profile) -> bool {
    supported_device(gpu) && gpu.free_bytes >= profile.min_gpu_headroom_bytes
}

// NVIDIA lists R620 as the corresponding branch for CUDA 13.5; 13.x
// minor-version compatibility can work on older drivers with limitations.
// Use R620 only as a conservative *planning* threshold for the large package.
// https://docs.nvidia.com/cuda/cuda-toolkit-release-notes/index.html#cuda-driver
#[cfg(feature = "inference")]
pub(crate) const CUDA13_5_PLANNING_DRIVER_BRANCH: u32 = 620;

#[cfg(feature = "inference")]
fn driver_branch(version: &str) -> Option<u32> {
    let (major, minor) = version.split_once('.')?;
    if minor
        .split('.')
        .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        || major.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    major.parse().ok()
}

/// A read-only candidate for the separate official CUDA engine package.
/// This is not a CUDA driver compatibility or actual engine-offload proof.
#[cfg(feature = "inference")]
pub(crate) fn single_cuda_candidate(hardware: &Hardware) -> bool {
    cuda_candidate_reason(hardware) == "cuda-candidate-observed"
}

/// Narrow, read-only reasons for the existing conservative fresh-engine
/// guard. An unavailable observation must not be called incompatible.
#[cfg(feature = "inference")]
pub(crate) fn cuda_candidate_reason(hardware: &Hardware) -> &'static str {
    if hardware.gpu_visibility_filtered {
        return "gpu-visibility-filtered";
    }
    match hardware.gpu_observation {
        "nvidia-smi-observed" => {}
        "nvidia-smi-probe-busy" => return "gpu-probe-busy",
        "nvidia-smi-unavailable" => return "gpu-probe-tool-unavailable",
        _ => return "gpu-probe-failed-or-unverified",
    }
    let gpu = match hardware.gpus.as_slice() {
        [] => return "no-nvidia-device-observed",
        [gpu] => gpu,
        _ => return "multiple-devices-unselected",
    };
    if !supported_device(gpu) {
        return "gpu-selection-or-capability-unverified";
    }
    match driver_branch(&gpu.driver) {
        None => return "driver-version-unobserved",
        Some(v) if v < CUDA13_5_PLANNING_DRIVER_BRANCH => return "driver-branch-below-required",
        _ => {}
    }
    if gpu.free_bytes == 0 {
        return "no-free-gpu-memory";
    }
    "cuda-candidate-observed"
}

/// Estimate the complete fixed 4B CUDA path before any engine exists. Host
/// headroom and device observation do not depend on an active engine. This
/// does not replace either device probe at startup or actual GPU offload.
#[cfg(feature = "inference")]
pub(crate) fn fixed_cuda_cold_hardware(hardware: &Hardware) -> serde_json::Value {
    use serde_json::json;
    let fixed = PROFILES[2];
    let device = cuda_candidate_reason(hardware);
    let gpu_bytes = match hardware.gpus.as_slice() {
        [gpu]
            if hardware.gpu_observation == "nvidia-smi-observed"
                && !hardware.gpu_visibility_filtered
                && supported_device(gpu) =>
        {
            Some(gpu.free_bytes)
        }
        _ => None,
    };
    let host = hardware.memory_available_bytes;
    let headroom_pass =
        |available: Option<u64>, required: u64| available.is_some_and(|v| v >= required);
    let eligible = device == "cuda-candidate-observed"
        && headroom_pass(gpu_bytes, fixed.min_gpu_headroom_bytes)
        && headroom_pass(host, fixed.min_host_headroom_bytes);
    json!({"schema":1,"profile":fixed.id,"backend":"cuda13",
        "status":if eligible {"cold-hardware-estimate-observed"} else {"cold-hardware-ineligible-or-unobserved"},
        "device_reason":device,"driver_branch_minimum":CUDA13_5_PLANNING_DRIVER_BRANCH,
        "available_gpu_bytes":gpu_bytes,"required_gpu_bytes":fixed.min_gpu_headroom_bytes,
        "available_host_bytes":host,"required_host_bytes":fixed.min_host_headroom_bytes,
        "actual_gpu_execution_verified":false,"observation_is_snapshot":true})
}

fn recommend(hardware: &Hardware, profile: Profile) -> Recommendation {
    let cpu_eligible = hardware.inference_build
        && hardware.cpu_preflight == Some(true)
        && hardware
            .memory_available_bytes
            .is_some_and(|v| v >= profile.min_host_headroom_bytes);
    // The runtime can see a different subset of physical devices. Until
    // device selection is explicit, do not automatically choose a card when
    // multiple GPUs or visibility filters make the mapping ambiguous.
    let gpu_eligible = cpu_eligible
        && hardware.gpu_offload_supported == Some(true)
        && !hardware.gpu_visibility_filtered
        && matches!(hardware.gpus.as_slice(), [gpu] if supported_gpu(gpu, profile));
    let (compute, reason) = if gpu_eligible {
        (
            Compute::GpuEstimate,
            "single observed supported NVIDIA GPU has estimated headroom; actual offload still unverified",
        )
    } else if profile.gpu_required {
        (
            Compute::None,
            "fixed physical sample requires observed GPU eligibility; no automatic CPU fallback",
        )
    } else if cpu_eligible {
        (
            Compute::Cpu,
            "observed host memory and verified external CPU package meet conservative starter estimate; GPU eligibility not established",
        )
    } else {
        (
            Compute::None,
            "inference, CPU or sufficient observable host memory not established",
        )
    };
    Recommendation {
        profile,
        compute,
        cpu_eligible,
        gpu_eligible,
        download_url: profile.url(),
        reason,
        local_deployment_preview: None,
    }
}

pub async fn snapshot(gpu_offload_supported: Option<bool>) -> Report {
    snapshot_for_engine(gpu_offload_supported, None).await
}

pub async fn snapshot_for_engine(
    gpu_offload_supported: Option<bool>,
    engine_ready: Option<bool>,
) -> Report {
    #[cfg(target_os = "linux")]
    let (memory_total_bytes, physical_available) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .map_or((None, None), |s| memory_info(&s));
    #[cfg(target_os = "linux")]
    let cgroup_headroom_bytes = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| cgroup_path(&s))
        .and_then(|relative| cgroup_headroom(Path::new("/sys/fs/cgroup"), &relative));
    #[cfg(windows)]
    let (memory_total_bytes, physical_available) = windows_memory()
        .map_or((None, None), |(total, available)| {
            (Some(total), Some(available))
        });
    #[cfg(not(any(target_os = "linux", windows)))]
    let (memory_total_bytes, physical_available) = (None, None);
    #[cfg(not(target_os = "linux"))]
    let cgroup_headroom_bytes = None;
    let memory_available_bytes = physical_available
        .map(|available| cgroup_headroom_bytes.map_or(available, |limit| available.min(limit)));
    #[cfg(feature = "inference")]
    let cpu_preflight = Some(engine_ready.unwrap_or_else(|| {
        crate::external_engine::VerifiedBundle::configured().is_ok_and(|v| v.is_some())
    }));
    #[cfg(not(feature = "inference"))]
    let cpu_preflight = {
        let _ = engine_ready;
        None
    };
    let (gpu_observation, gpus) = nvidia_gpus().await;
    let gpu_visibility_filtered = std::env::var_os("CUDA_VISIBLE_DEVICES").is_some()
        || std::env::var_os("NVIDIA_VISIBLE_DEVICES").is_some_and(|v| v != "all");
    let hardware = Hardware {
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        logical_cpus: std::thread::available_parallelism().ok().map(usize::from),
        inference_build: cfg!(feature = "inference"),
        cpu_preflight,
        gpu_offload_supported,
        cuda_build_targets: None, // independent of the Rust control-plane build
        memory_total_bytes,
        memory_available_bytes,
        cgroup_headroom_bytes,
        cgroup_memory_observation: if cfg!(windows) {
            "Windows available physical memory observation; job limits are not measured"
        } else if cgroup_headroom_bytes.is_some() {
            "visible finite cgroup headroom applied"
        } else {
            "no accessible finite cgroup limit; host estimate may not reflect quota"
        },
        gpu_observation,
        gpu_visibility_filtered,
        gpus,
    };
    Report {
        profiles: PROFILES
            .into_iter()
            .map(|p| recommend(&hardware, p))
            .collect(),
        hardware,
        official_engine_plan: None,
        scope: "read-only point-in-time host memory and NVIDIA observations; conservative starter estimates, not reservation, disk-capacity guarantee, actual GPU placement, benchmark or general model compatibility",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_and_cgroup_bounds_are_conservative() {
        assert_eq!(
            memory_info("MemTotal: 2048 kB\nMemAvailable: 1024 kB\n"),
            (Some(2 * MIB), Some(MIB))
        );
        assert_eq!(
            memory_info("MemTotal: 1000 kB\nMemAvailable: 2000 kB\n").1,
            None
        );
        assert_eq!(memory_info("MemTotal: 1000 kB\nMemAvailable: 10\n").1, None);
        assert_eq!(
            memory_info("MemTotal: 1000 kB\nMemAvailable: 10 kB\nMemAvailable: 20 kB\n").1,
            None
        );
        assert_eq!(cgroup_path("0::/child\n"), Some("child".into()));
        assert!(cgroup_path("0::/../escape").is_none());
        let tmp = tempfile::tempdir().unwrap();
        let child = tmp.path().join("child");
        std::fs::create_dir(&child).unwrap();
        for (dir, limit, used) in [
            (tmp.path(), "2048", "1536"),
            (child.as_path(), "4096", "2048"),
        ] {
            std::fs::write(dir.join("memory.max"), limit).unwrap();
            std::fs::write(dir.join("memory.current"), used).unwrap();
        }
        assert_eq!(cgroup_headroom(tmp.path(), Path::new("child")), Some(512));
        std::fs::write(child.join("memory.current"), "9000").unwrap();
        assert_eq!(cgroup_headroom(tmp.path(), Path::new("child")), Some(0));
        assert_eq!(cgroup_headroom(tmp.path(), Path::new("missing")), None);
    }

    #[test]
    fn windows_memory_observation_requires_valid_native_byte_counts() {
        assert_eq!(
            validated_windows_memory(16 * GIB, 9 * GIB),
            Some((16 * GIB, 9 * GIB))
        );
        assert_eq!(validated_windows_memory(123, 0), Some((123, 0)));
        for (total, available) in [(0, 0), (0, 1), (42, 43), (1, u64::MAX)] {
            assert_eq!(validated_windows_memory(total, available), None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_memory_is_observed_via_native_ram_api() {
        // Native CI must observe real RAM even with features disabled.
        // No synthetic fallback or assumption about an exact runner size.
        let (total, available) = windows_memory().expect("native RAM observation failed");
        assert!(total > 0 && available <= total);
    }

    #[test]
    fn gpu_parser_rejects_ambiguous_and_invalid_observations() {
        let row = "0, NVIDIA RTX 4090, 24576, 20000, 8.9, 580.95.05, [N/A]";
        let devices = parse_gpus(row).unwrap();
        assert_eq!(devices[0].free_bytes, 20_000 * MIB);
        assert!(parse_gpus(&format!("{row}\n{row}")).is_none());
        assert!(parse_gpus("0, NVIDIA, 20, 21, 8.9, 580, Disabled").is_none());
        assert!(parse_gpus("0, NVIDIA, 24, N/A, 8.9, 580, Disabled").is_none());
        assert!(parse_gpus("corrupt").is_none());
    }

    #[test]
    fn gpu_estimate_requires_device_and_headroom() {
        let profile = PROFILES[0];
        let mut gpu = parse_gpus("0, NVIDIA RTX 3060, 12288, 10000, 8.6, 621.24, [N/A]")
            .unwrap()
            .remove(0);
        assert!(supported_gpu(&gpu, profile));
        gpu.mig_mode = "Enabled".into();
        assert!(!supported_gpu(&gpu, profile));
        gpu.mig_mode = "[N/A]".into();
        gpu.free_bytes = profile.min_gpu_headroom_bytes - 1;
        assert!(!supported_gpu(&gpu, profile));
        gpu.free_bytes = profile.min_gpu_headroom_bytes;
        gpu.compute_capability = "7.5".into();
        assert!(!supported_gpu(&gpu, profile));
    }

    #[cfg(feature = "inference")]
    #[test]
    fn fixed_cuda_cold_hardware_distinguishes_unknown_driver_and_low_headroom() {
        let mut hw = Hardware {
            os: "windows",
            architecture: "x86_64",
            logical_cpus: Some(8),
            inference_build: true,
            cpu_preflight: Some(false),
            gpu_offload_supported: Some(false),
            cuda_build_targets: None,
            memory_total_bytes: Some(16 * GIB),
            memory_available_bytes: Some(4 * GIB),
            cgroup_headroom_bytes: None,
            cgroup_memory_observation: "fixture",
            gpu_observation: "nvidia-smi-observed",
            gpu_visibility_filtered: false,
            gpus: parse_gpus("0, NVIDIA RTX 3060, 12288, 6144, 8.6, 621.24, [N/A]").unwrap(),
        };
        let observed = |hw: &Hardware, reason, status| {
            assert_eq!(cuda_candidate_reason(hw), reason);
            assert_eq!(
                single_cuda_candidate(hw),
                reason == "cuda-candidate-observed"
            );
            let view = fixed_cuda_cold_hardware(hw);
            assert_eq!(view["device_reason"], reason);
            assert_eq!(view["status"], status);
            assert_eq!(view["actual_gpu_execution_verified"], false);
            assert_eq!(view["required_gpu_bytes"], 6 * GIB);
            assert_eq!(view["required_host_bytes"], 4 * GIB);
            assert!(view["observation_is_snapshot"].as_bool().unwrap());
        };
        let yes = "cold-hardware-estimate-observed";
        let no = "cold-hardware-ineligible-or-unobserved";
        observed(&hw, "cuda-candidate-observed", yes);
        hw.gpus[0].free_bytes = 6 * GIB - 1;
        observed(&hw, "cuda-candidate-observed", no);
        hw.gpus[0].free_bytes = 0;
        observed(&hw, "no-free-gpu-memory", no);
        hw.gpus[0].free_bytes = 6 * GIB;
        hw.memory_available_bytes = None;
        observed(&hw, "cuda-candidate-observed", no);
        hw.memory_available_bytes = Some(4 * GIB - 1);
        observed(&hw, "cuda-candidate-observed", no);
        hw.memory_available_bytes = Some(4 * GIB);
        hw.gpus[0].driver = "619.99".into();
        observed(&hw, "driver-branch-below-required", no);
        hw.gpus[0].driver = "N/A".into();
        observed(&hw, "driver-version-unobserved", no);
        hw.gpus[0].driver = "621.24".into();
        hw.gpus[0].mig_mode = "Enabled".into();
        observed(&hw, "gpu-selection-or-capability-unverified", no);
        hw.gpus[0].mig_mode = "[N/A]".into();
        let mut other = hw.gpus[0].clone();
        other.index = 1;
        hw.gpus.push(other);
        observed(&hw, "multiple-devices-unselected", no);
        hw.gpus.pop();
        hw.gpu_visibility_filtered = true;
        observed(&hw, "gpu-visibility-filtered", no);
        assert!(fixed_cuda_cold_hardware(&hw)["available_gpu_bytes"].is_null());
        hw.gpu_visibility_filtered = false;
        for (state, reason) in [
            ("nvidia-smi-probe-busy", "gpu-probe-busy"),
            ("nvidia-smi-unavailable", "gpu-probe-tool-unavailable"),
            (
                "nvidia-smi-unavailable-or-invalid",
                "gpu-probe-failed-or-unverified",
            ),
        ] {
            hw.gpu_observation = state;
            observed(&hw, reason, no);
            assert!(fixed_cuda_cold_hardware(&hw)["available_gpu_bytes"].is_null());
        }
        hw.gpu_observation = "nvidia-smi-observed";
        hw.gpus.clear();
        observed(&hw, "no-nvidia-device-observed", no);
    }

    #[test]
    fn recommendations_fail_closed_and_do_not_claim_placement() {
        let mut hw = Hardware {
            os: "linux",
            architecture: "x86_64",
            logical_cpus: Some(8),
            inference_build: true,
            cpu_preflight: Some(true),
            gpu_offload_supported: Some(true),
            cuda_build_targets: None,
            memory_total_bytes: Some(8 * GIB),
            memory_available_bytes: Some(4 * GIB),
            cgroup_headroom_bytes: None,
            cgroup_memory_observation: "not measured",
            gpu_observation: "observed",
            gpu_visibility_filtered: false,
            gpus: parse_gpus("0, NVIDIA RTX 4090, 24576, 20000, 8.9, 580.95.05, [N/A]").unwrap(),
        };
        let profile = PROFILES[0];
        assert_eq!(recommend(&hw, profile).compute, Compute::GpuEstimate);
        let fixed = PROFILES[2];
        assert_eq!(fixed.bytes, 2_497_280_256);
        assert!(fixed.gpu_required && fixed.url().is_none());
        assert_eq!(
            fixed.source_revision,
            Some("bc640142c66e1fdd12af0bd68f40445458f3869b")
        );
        assert_eq!(recommend(&hw, fixed).compute, Compute::GpuEstimate);
        hw.gpu_offload_supported = Some(false);
        assert_eq!(recommend(&hw, fixed).compute, Compute::None);
        assert_eq!(recommend(&hw, profile).compute, Compute::Cpu);
        hw.gpu_offload_supported = Some(true);
        hw.gpus = parse_gpus("0, NVIDIA RTX 3060, 12288, 10000, 8.6, 580.95.05, [N/A]").unwrap();
        assert_eq!(recommend(&hw, profile).compute, Compute::GpuEstimate);
        hw.gpu_visibility_filtered = true;
        assert_eq!(recommend(&hw, profile).compute, Compute::Cpu);
        hw.gpu_visibility_filtered = false;
        hw.gpus[0].mig_mode = "Enabled".into();
        assert_eq!(recommend(&hw, profile).compute, Compute::Cpu);
        hw.gpus[0].mig_mode = "[N/A]".into();
        hw.gpu_offload_supported = None;
        assert_eq!(recommend(&hw, profile).compute, Compute::Cpu);
        hw.memory_available_bytes = None;
        assert_eq!(recommend(&hw, profile).compute, Compute::None);
        hw.memory_available_bytes = Some(8 * GIB);
        hw.inference_build = false;
        assert_eq!(recommend(&hw, profile).compute, Compute::None);
    }
}
