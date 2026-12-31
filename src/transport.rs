//! Authenticated QUIC between model peers. A ticket carries the expected public
//! key and a random per-share capability. Neither registry nor API credentials
//! are sent on this protocol. Each stream transfers exactly one object.
use crate::p2p::{Service, UploadSession};
use anyhow::{Context, Result, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, NetReportConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr, Watcher,
    endpoint::{
        BindOpts, ConnectOptions, Connection, PortmapperConfig, QuicTransportConfig, RecvStream,
        SendStream, presets,
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex as StdMutex, OnceLock, Weak},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{Mutex, Semaphore},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

// Keep the v1 wire protocol interoperable with existing peers.
const ALPN: &[u8] = b"burncloud/gguf/1";
const LEGACY_ALPN: &[u8] = b"olama/gguf/1";
const HANDSHAKE: Duration = Duration::from_secs(8);
const TRANSFER: Duration = Duration::from_secs(3600);
const IDLE: Duration = Duration::from_secs(30);
// A trickle can keep the idle timer alive indefinitely. Bound the body of a
// 4 MiB piece independently, after READY (not intentional sender admission).
const PIECE_BODY_DEADLINE: Duration = Duration::from_secs(180);
// Bound ACK observation from READY, not from queue submission. A FIN can
// be queued while much of the body is still in flight. Allow the receiver's
// existing piece deadline plus a bounded ACK margin; do not loosen receive.
const PIECE_ACK_DEADLINE: Duration = Duration::from_secs(210);
const HEARTBEAT: Duration = Duration::from_secs(8);
const PENDING: u8 = 2;
const DENIED: u8 = 1;
const READY: u8 = 0;
const CAP_LEN: usize = 64;
const MAX_PEERS: usize = 32;
const MAX_UPLOADS: usize = 12;
const PER_CONNECTION: usize = 16;
const MAX_ADDRS: usize = 32;

/// Only network/stream interruption is retryable; DENIED, invalid frames,
/// oversized responses and checksum failures must not be retried as transient.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RecoverablePeerStream;
impl std::fmt::Display for RecoverablePeerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer stream interrupted")
    }
}

/// A typed diagnostic reason, still classified as a recoverable stream error.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerPieceBodyDeadline;
impl std::fmt::Display for PeerPieceBodyDeadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer piece body deadline exceeded")
    }
}

/// An unfinished NOQ SendStream normally emits FIN on Drop. That disguises
/// partial writes as a successful EOF when a timeout cancels the task. Reset
/// abandoned streams instead, including cancellation of the outer future.
struct ResponseStream {
    stream: SendStream,
    finished: bool,
}
impl ResponseStream {
    fn new(stream: SendStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }
    fn finish(&mut self) -> Result<()> {
        self.stream.finish()?;
        self.finished = true;
        Ok(())
    }
}
impl Drop for ResponseStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.stream.reset(1u32.into());
        }
    }
}

fn response_limit(piece: Option<u32>) -> usize {
    if piece.is_some() { 4 << 20 } else { 32 << 20 }
}

// Publish complete key material atomically. A concurrent opener must either see
// the existing identity or load the winner of persist_noclobber.
fn identity(root: &Path) -> Result<SecretKey> {
    let path = root.join("identity.key");
    if !path.try_exists()? {
        let key = SecretKey::generate();
        let mut file = NamedTempFile::new_in(root)?;
        file.write_all(&key.to_bytes())?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(&path) {
            Ok(_) => return Ok(key),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.error.into()),
        }
    }
    let meta = fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_file() && meta.len() == 32,
        "invalid P2P identity file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "identity.key must be private (chmod 600)"
        );
    }
    let bytes = fs::read(path)?;
    Ok(SecretKey::from_bytes(
        bytes
            .as_slice()
            .try_into()
            .context("invalid identity size")?,
    ))
}

fn listen_ports(root: &Path) -> Result<(u16, u16)> {
    match crate::config::var("BURNCLOUD_P2P_PORT") {
        Ok(value) => {
            let port = value.trim().parse().context("invalid BURNCLOUD_P2P_PORT")?;
            return Ok((port, port));
        }
        Err(std::env::VarError::NotUnicode(_)) => bail!("invalid BURNCLOUD_P2P_PORT"),
        Err(std::env::VarError::NotPresent) => {}
    }
    let saved = match fs::read_to_string(root.join("identity.port")) {
        Ok(value) => value,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((0, 0)),
        Err(e) => return Err(e.into()),
    };
    let mut values = saved.lines();
    let v4 = values.next().context("missing P2P UDP port")?.parse()?;
    let v6 = values.next().map(str::parse).transpose()?.unwrap_or(v4);
    ensure!(values.next().is_none(), "invalid P2P UDP port file");
    Ok((v4, v6))
}

fn valid_ip(addr: &SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local())
        && !matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
}

/// Only the device owner's explicit configuration may select relay servers.
/// Private cleartext relay URLs are allowed solely on numeric loopback for
/// controlled local development and tests; remote relays require HTTPS.
pub fn configured_relay_mode(relay: bool, configured: Option<&str>) -> Result<RelayMode> {
    let Some(configured) = configured else {
        return Ok(if relay {
            RelayMode::Default
        } else {
            RelayMode::Disabled
        });
    };
    ensure!(
        relay,
        "BURNCLOUD_P2P_RELAY_URLS requires relay or receive-relay mode"
    );
    ensure!(
        !configured.is_empty() && configured.len() <= 4096,
        "invalid BURNCLOUD_P2P_RELAY_URLS"
    );
    let mut urls = BTreeSet::new();
    for item in configured.split(',') {
        let raw = item.trim();
        ensure!(
            !raw.is_empty() && raw.len() <= 512 && !raw.contains('@'),
            "invalid configured relay URL"
        );
        let url: RelayUrl = raw
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid configured relay URL"))?;
        let loopback_http = url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
            && url.port().is_some();
        ensure!(
            (url.scheme() == "https" || loopback_http)
                && url.host_str().is_some()
                && url.port_or_known_default().is_some_and(|port| port != 0)
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "configured relay must be a bare HTTPS URL or explicit numeric loopback HTTP URL"
        );
        ensure!(urls.insert(url), "duplicate configured relay URL");
        ensure!(
            urls.len() <= 8,
            "at most eight configured relay URLs are supported"
        );
    }
    Ok(RelayMode::custom(urls))
}

// Authorization belongs to the owner-configured relay, not to a model ticket.
// Never use an environment variable containing the secret or a URL query.
// Parse only an owner-private local file and match every prevalidated relay
// URL exactly; errors and diagnostics must not contain token or file contents.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayAuthEntry {
    url: String,
    token: String,
}

pub fn configured_relay_mode_with_auth(
    relay: bool,
    configured: Option<&str>,
    auth: Option<&[u8]>,
) -> Result<RelayMode> {
    let mode = configured_relay_mode(relay, configured)?;
    let Some(auth) = auth else {
        return Ok(mode);
    };
    let RelayMode::Custom(map) = mode else {
        bail!("private relay authorization requires explicit owner relay URLs");
    };
    ensure!(
        !auth.is_empty() && auth.len() <= 16384,
        "invalid private relay authorization size"
    );
    let entries: Vec<RelayAuthEntry> = serde_json::from_slice(auth)
        .map_err(|_| anyhow::anyhow!("invalid private relay authorization format"))?;
    ensure!(
        entries.len() == map.len() && entries.len() <= 8,
        "private relay authorization must cover every configured relay exactly once"
    );
    let mut seen = BTreeSet::new();
    let mut configs = Vec::new();
    for entry in entries {
        let url: RelayUrl = entry
            .url
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid private relay authorization URL"))?;
        let original = map
            .get(&url)
            .context("private relay authorization URL is outside the owner allowlist")?;
        ensure!(
            seen.insert(url),
            "duplicate private relay authorization URL"
        );
        ensure!(
            (32..=256).contains(&entry.token.len())
                && entry
                    .token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid private relay authorization token format"
        );
        // Preserve the existing URL and discovery configuration. Iroh sends
        // its token in the native WebSocket Authorization header; no ticket,
        // query string, JSON status, or persisted model state receives it.
        configs.push(original.as_ref().clone().with_auth_token(entry.token));
    }
    Ok(RelayMode::Custom(configs.into_iter().collect()))
}

#[cfg(all(feature = "inference", any(unix, windows)))]
pub fn read_owner_relay_auth(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "relay authorization requires an absolute owner-private file"
    );
    #[cfg(windows)]
    let file = {
        let parent = path
            .parent()
            .context("relay authorization parent missing")?;
        let leaf = path
            .file_name()
            .context("relay authorization file missing")?;
        let checked = cigar_windows_ipc::PrivateStorageDirectory::open(parent, false)
            .map_err(|_| anyhow::anyhow!("relay authorization directory must be owner-private"))?;
        checked
            .verify()
            .map_err(|_| anyhow::anyhow!("relay authorization directory must be owner-private"))?;
        cigar_windows_ipc::open_owner_only_credential_file(&checked.path().join(leaf))
            .map_err(|_| anyhow::anyhow!("relay authorization file must be owner-private"))?
    };
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::MetadataExt;
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| anyhow::anyhow!("cannot open owner-private relay authorization file"))?;
        let file = fs::File::from(fd);
        let m = file
            .metadata()
            .map_err(|_| anyhow::anyhow!("cannot verify relay authorization file"))?;
        ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == rustix::process::getuid().as_raw()
                && m.mode() & 0o077 == 0,
            "relay authorization requires an owner-private regular file"
        );
        file
    };
    let mut raw = Vec::new();
    file.take(16385)
        .read_to_end(&mut raw)
        .map_err(|_| anyhow::anyhow!("cannot read owner-private relay authorization file"))?;
    ensure!(
        !raw.is_empty() && raw.len() <= 16384,
        "invalid private relay authorization size"
    );
    Ok(raw)
}

#[cfg(not(all(feature = "inference", any(unix, windows))))]
pub fn read_owner_relay_auth(_path: &Path) -> Result<Vec<u8>> {
    bail!("this build does not provide protected owner relay authorization files")
}

fn checked_destination(address: EndpointAddr, allowed: &RelayMap) -> Result<EndpointAddr> {
    checked_destination_with_policy(address, allowed, false)
}

fn checked_destination_with_policy(
    mut address: EndpointAddr,
    allowed: &RelayMap,
    relay_only: bool,
) -> Result<EndpointAddr> {
    ensure!(address.addrs.len() <= MAX_ADDRS, "too many peer addresses");
    // A ticket can never choose the relay infrastructure. Direct mode has
    // an empty allowlist; custom mode uses only the owner's configured map.
    address.addrs.retain(|addr| match addr {
        TransportAddr::Ip(ip) => !relay_only && valid_ip(ip),
        TransportAddr::Relay(url) => allowed.contains(url),
        _ => false,
    });
    ensure!(
        !address.is_empty(),
        "peer has no usable addresses in current relay mode"
    );
    Ok(address)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SenderCc {
    #[default]
    Cubic,
    Bbr3,
}
impl SenderCc {
    fn parse(value: &str, relay: bool) -> Result<Self> {
        match value {
            "cubic" => Ok(Self::Cubic),
            "bbr3" if !relay => Ok(Self::Bbr3),
            "bbr3" => bail!("experimental BBR3 sender is restricted to direct-only evaluation"),
            _ => bail!("BURNCLOUD_P2P_SENDER_CC must be cubic or bbr3"),
        }
    }
    pub(crate) fn selected(relay: bool) -> Result<Self> {
        let value = match crate::config::var("BURNCLOUD_P2P_SENDER_CC") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => "cubic".into(),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("BURNCLOUD_P2P_SENDER_CC must be UTF-8")
            }
        };
        Self::parse(&value, relay)
    }
    #[cfg(all(feature = "inference", target_os = "linux"))]
    pub(crate) fn is_cubic(&self) -> bool {
        *self == Self::Cubic
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr3 => "bbr3",
        }
    }
}

struct State {
    endpoint: Endpoint,
    allowed_relays: RelayMap,
    listener: Option<JoinHandle<()>>,
    sender_cc: Option<SenderCc>,
    relay_only: bool,
    seed_bind_ip: Option<Ipv4Addr>,
}

impl Drop for State {
    fn drop(&mut self) {
        // Dropping the accept loop drops both levels of JoinSet as well.
        if let Some(listener) = &self.listener {
            listener.abort();
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[cfg(feature = "inference")]
pub(crate) enum SeedTransport {
    PrivateIpv4(Ipv4Addr),
    AuthenticatedRelay,
    #[cfg(target_os = "linux")]
    ResidentIpv4(Ipv4Addr, u16, SenderCc),
}

#[cfg(feature = "inference")]
fn private_seed_ip(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

#[derive(Clone)]
pub struct Node(Arc<State>);

impl Node {
    pub async fn bind(
        root: &Path,
        relay_mode: RelayMode,
        service: Service,
        ephemeral: bool,
    ) -> Result<Self> {
        let allowed_relays = relay_mode.relay_map();
        let relay = !allowed_relays.is_empty();
        let sender_cc = SenderCc::selected(relay)?;
        fs::create_dir_all(root)?;
        let (port_v4, port_v6) = if ephemeral {
            (0, 0)
        } else {
            listen_ports(root)?
        };
        let config = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams((PER_CONNECTION as u32).into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None)
            .receive_window((16u32 << 20).into())
            .send_window(16 << 20);
        let config = match sender_cc {
            SenderCc::Cubic => config.build(),
            SenderCc::Bbr3 => config
                .congestion_controller_factory(Arc::new(
                    noq_proto::congestion::Bbr3Config::default(),
                ))
                .build(),
        };
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(identity(root)?)
            .alpns(vec![ALPN.to_vec(), LEGACY_ALPN.to_vec()])
            .transport_config(config)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::UNSPECIFIED, port_v4))?
            .bind_addr_with_opts(
                (Ipv6Addr::UNSPECIFIED, port_v6),
                BindOpts::default().set_is_required(false),
            )?;
        builder = if relay {
            builder.relay_mode(relay_mode)
        } else {
            builder
                .relay_mode(RelayMode::Disabled)
                .net_report_config(NetReportConfig::minimal())
        };
        let endpoint = builder
            .bind()
            .await
            .context("cannot bind P2P UDP port; choose another BURNCLOUD_P2P_PORT")?;
        // The OS chooses independent ephemeral ports for IPv4 and IPv6.
        // Preserve both so previously issued tickets survive a restart.
        let sockets = endpoint.bound_sockets();
        let v4 = sockets
            .iter()
            .find(|a| a.is_ipv4())
            .context("missing P2P IPv4 socket")?;
        let v6 = sockets
            .iter()
            .find(|a| a.is_ipv6())
            .map_or(port_v6, SocketAddr::port);
        let ports = format!("{}\n{v6}\n", v4.port());
        let port_file = root.join("identity.port");
        if !fs::read_to_string(&port_file).is_ok_and(|old| old == ports) {
            let mut tmp = NamedTempFile::new_in(root)?;
            tmp.write_all(ports.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(port_file)?;
        }

        if relay {
            // A temporary relay outage must not prevent local transfers.
            let _ = timeout(Duration::from_secs(5), endpoint.online()).await;
        } else {
            // Interface enumeration may finish just after bind.
            let _ = timeout(Duration::from_millis(500), async {
                while endpoint.addr().ip_addrs().next().is_none() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        }
        let listener = tokio::spawn(accept(endpoint.clone(), service));
        Ok(Self(Arc::new(State {
            endpoint,
            allowed_relays,
            listener: Some(listener),
            sender_cc: Some(sender_cc),
            relay_only: false,
            seed_bind_ip: None,
        })))
    }

    /// Owner-operated standalone source. One-shot modes retain fresh
    /// in-memory identity and their original private/relay bind restrictions.
    /// Linux resident mode uses its dedicated owner state and exact IPv4 port.
    #[cfg(feature = "inference")]
    pub(crate) async fn bind_ephemeral_seed(
        relay_mode: RelayMode,
        service: Service,
        transport: SeedTransport,
        identity_root: &Path,
    ) -> Result<Self> {
        let relay = matches!(transport, SeedTransport::AuthenticatedRelay);
        #[cfg(target_os = "linux")]
        let stable_identity = matches!(transport, SeedTransport::ResidentIpv4(..));
        #[cfg(not(target_os = "linux"))]
        let stable_identity = false;
        let (bind_ip, bind_port) = match transport {
            SeedTransport::PrivateIpv4(ip) => {
                ensure!(
                    private_seed_ip(ip),
                    "one-shot sender binds only explicit private IPv4"
                );
                (Some(ip), 0)
            }
            SeedTransport::AuthenticatedRelay => (None, 0),
            #[cfg(target_os = "linux")]
            SeedTransport::ResidentIpv4(ip, port, _) => {
                ensure!(
                    port >= 1024 && valid_ip(&SocketAddr::from((ip, port))),
                    "resident sender requires an explicit unicast IPv4 and nonprivileged port"
                );
                (Some(ip), port)
            }
        };
        ensure!(
            if relay {
                matches!(&relay_mode, RelayMode::Custom(_))
            } else {
                matches!(&relay_mode, RelayMode::Disabled)
            },
            "one-shot seed transport policy mismatch"
        );
        let allowed_relays = relay_mode.relay_map();
        let sender_cc = match transport {
            #[cfg(target_os = "linux")]
            SeedTransport::ResidentIpv4(_, _, selected) => selected,
            _ => SenderCc::selected(relay)?,
        };
        let config = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams((PER_CONNECTION as u32).into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None)
            .receive_window((16u32 << 20).into())
            .send_window(16 << 20);
        let config = match sender_cc {
            SenderCc::Cubic => config.build(),
            SenderCc::Bbr3 => config
                .congestion_controller_factory(Arc::new(
                    noq_proto::congestion::Bbr3Config::default(),
                ))
                .build(),
        };
        let key = if stable_identity {
            identity(identity_root)?
        } else {
            SecretKey::generate()
        };
        let builder = Endpoint::builder(presets::Minimal)
            .secret_key(key)
            .alpns(vec![ALPN.to_vec(), LEGACY_ALPN.to_vec()])
            .transport_config(config)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports();
        let builder = if let Some(ip) = bind_ip {
            builder
                .bind_addr((ip, bind_port))?
                .relay_mode(RelayMode::Disabled)
                .net_report_config(NetReportConfig::minimal())
        } else {
            builder.relay_mode(relay_mode)
        };
        let endpoint = builder
            .bind()
            .await
            .context("one-shot source bind failed")?;
        if relay {
            ensure!(
                endpoint.bound_sockets().is_empty(),
                "relay-only source bound IP socket"
            );
            timeout(Duration::from_secs(15), endpoint.online())
                .await
                .context("one-shot owner relay did not become available")?;
        } else {
            let expected_ip = bind_ip.context("one-shot bind IP absent")?;
            let sockets = endpoint.bound_sockets();
            ensure!(
                !sockets.is_empty()
                    && sockets.iter().all(|a| {
                        a.ip() == IpAddr::V4(expected_ip)
                            && (bind_port == 0 || a.port() == bind_port)
                    }),
                "owned source bound unexpected IP socket"
            );
        }
        let listener = tokio::spawn(accept(endpoint.clone(), service));
        Ok(Self(Arc::new(State {
            endpoint,
            allowed_relays,
            listener: Some(listener),
            sender_cc: Some(sender_cc),
            relay_only: relay,
            seed_bind_ip: bind_ip,
        })))
    }

    /// Explicit receiver-only endpoint: no filesystem identity, no saved ports,
    /// no advertised incoming ALPN and no upload accept loop. Iroh provides
    /// a fresh cryptographic identity when no secret key is supplied.
    pub async fn bind_receive_only(relay_mode: RelayMode) -> Result<Self> {
        Self::bind_receive_only_with_policy(relay_mode, false).await
    }

    /// Disable IP transports on the receiver itself, not through a firewall.
    /// The owner-selected custom relay allowlist still applies to every ticket.
    pub async fn bind_receive_only_with_policy(
        relay_mode: RelayMode,
        relay_only: bool,
    ) -> Result<Self> {
        ensure!(
            !relay_only || matches!(&relay_mode, RelayMode::Custom(_)),
            "forced relay requires an explicit custom relay allowlist"
        );
        let allowed_relays = relay_mode.relay_map();
        let relay = !allowed_relays.is_empty();
        let config = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams((PER_CONNECTION as u32).into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None)
            .receive_window((16u32 << 20).into())
            .send_window(16 << 20)
            .build();
        let builder = Endpoint::builder(presets::Minimal)
            .alpns(Vec::new())
            .transport_config(config)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports();
        let builder = if relay_only {
            builder
        } else {
            builder
                .bind_addr((Ipv4Addr::UNSPECIFIED, 0))?
                .bind_addr_with_opts(
                    (Ipv6Addr::UNSPECIFIED, 0),
                    BindOpts::default().set_is_required(false),
                )?
        };
        // Relay is separately and explicitly opted into by the device owner.
        // The direct-only mode must never contact the public relay service.
        let builder = if relay {
            builder.relay_mode(relay_mode)
        } else {
            builder
                .relay_mode(RelayMode::Disabled)
                .net_report_config(NetReportConfig::minimal())
        };
        let endpoint = builder
            .bind()
            .await
            .context("cannot bind ephemeral P2P receiver")?;
        if relay {
            // Relay outage must not prevent an otherwise reachable direct peer.
            let _ = timeout(Duration::from_secs(5), endpoint.online()).await;
        }
        Ok(Self(Arc::new(State {
            endpoint,
            allowed_relays,
            listener: None,
            sender_cc: None,
            relay_only,
            seed_bind_ip: None,
        })))
    }

    /// Read the latest report produced by the existing owner-selected endpoint.
    /// No new probes, network calls, relay URLs, IP addresses, or ports here.
    /// A missing report or a direct-only endpoint is explicitly not evidence
    /// that UDP, IPv6, or NAT traversal failed.
    pub(crate) fn network_observation(&self) -> Value {
        let sockets = self.0.endpoint.bound_sockets();
        let (v4, v6) = (
            sockets.iter().any(SocketAddr::is_ipv4),
            sockets.iter().any(SocketAddr::is_ipv6),
        );
        if self.0.allowed_relays.is_empty() {
            return json!({"report_status":"disabled","bound_ipv4":v4,"bound_ipv6":v6});
        }
        let Some(report) = self.0.endpoint.net_report().get() else {
            return json!({"report_status":"pending","bound_ipv4":v4,"bound_ipv6":v6});
        };
        use iroh::unstable_net_report::Probe;
        let minimum = |kind| {
            report
                .relay_latency
                .iter()
                .filter(|(probe, _, _)| *probe == kind)
                .map(|(_, _, latency)| latency.as_millis() as u64)
                .min()
        };
        json!({"report_status":"available","bound_ipv4":v4,"bound_ipv6":v6,
            "udp_ipv4_roundtrip":report.udp_v4,"udp_ipv6_roundtrip":report.udp_v6,
            "mapping_varies_ipv4":report.mapping_varies_by_dest_ipv4,
            "mapping_varies_ipv6":report.mapping_varies_by_dest_ipv6,
            "global_ipv4_observed":report.global_v4.is_some(),
            "global_ipv6_observed":report.global_v6.is_some(),
            "preferred_relay_observed":report.preferred_relay.is_some(),
            "https_relay_min_ms":minimum(Probe::Https),
            "qad_ipv4_min_ms":minimum(Probe::QadIpv4),
            "qad_ipv6_min_ms":minimum(Probe::QadIpv6)})
    }

    pub(crate) fn sender_congestion_control(&self) -> Option<&'static str> {
        self.0.sender_cc.map(SenderCc::label)
    }

    pub fn address(&self) -> EndpointAddr {
        let ep = &self.0.endpoint;
        if let Some(ip) = self.0.seed_bind_ip {
            let mut result = EndpointAddr::new(ep.id());
            for socket in ep.bound_sockets() {
                if socket.ip() == IpAddr::V4(ip) {
                    result = result.with_ip_addr(socket);
                }
            }
            return result;
        }
        let addr = ep.addr();
        let mut result = EndpointAddr::from_parts(
            ep.id(),
            addr.addrs
                .into_iter()
                .filter(|a| match a {
                    TransportAddr::Ip(ip) => !self.0.relay_only && valid_ip(ip),
                    TransportAddr::Relay(url) => self.0.allowed_relays.contains(url),
                    _ => false,
                })
                .take(MAX_ADDRS - 1),
        );
        if !self.0.relay_only
            && !result.ip_addrs().any(|ip| ip.is_ipv4())
            && let Some(socket) = ep.bound_sockets().into_iter().find(SocketAddr::is_ipv4)
        {
            result =
                result.with_ip_addr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), socket.port()));
        }
        result
    }

    pub async fn connect(&self, addr: EndpointAddr) -> Result<Peer> {
        let addr = if self.0.relay_only {
            checked_destination_with_policy(addr, &self.0.allowed_relays, true)?
        } else {
            checked_destination(addr, &self.0.allowed_relays)?
        };
        ensure!(
            addr.id != self.0.endpoint.id(),
            "cannot download from this node itself"
        );
        let connection = self.dial(&addr).await?;
        Ok(Peer(Arc::new(Session {
            node: self.clone(),
            addr,
            connection: Mutex::new(SessionConnection::new(connection)),
        })))
    }

    async fn dial(&self, addr: &EndpointAddr) -> Result<Connection> {
        let options = ConnectOptions::new().with_additional_alpns(vec![LEGACY_ALPN.to_vec()]);
        let result = timeout(HANDSHAKE, async {
            let connecting = self
                .0
                .endpoint
                .connect_with_opts(addr.clone(), ALPN, options)
                .await?;
            Ok::<Connection, anyhow::Error>(connecting.await?)
        })
        .await
        .context("peer handshake timed out")
        .and_then(|v| v);
        let private_auth = self
            .0
            .allowed_relays
            .relays::<Vec<_>>()
            .iter()
            .any(|r| r.auth_token.is_some());
        let connection = redact_owner_relay_failure(result, private_auth)?;
        ensure!(connection.remote_id() == addr.id, "incorrect peer identity");
        Ok(connection)
    }
}

// A relay's denial text is remote input. In private authorization mode,
// discard the error chain rather than risk exposing reflected credentials.
fn redact_owner_relay_failure<T>(result: Result<T>, private_auth: bool) -> Result<T> {
    if private_auth {
        result.map_err(|_| anyhow::anyhow!("owner relay peer connection failed"))
    } else {
        result
    }
}

struct Session {
    node: Node,
    addr: EndpointAddr,
    connection: Mutex<SessionConnection>,
}

// Keep redial accounting with the logical peer rather than the QUIC
// connection, whose counters reset after reconnecting. The same lock
// serializes redials and lets concurrent callers share the replacement.
struct SessionConnection {
    connection: Connection,
    redial_attempts: u64,
    redial_successes: u64,
    redial_failures: u64,
    consecutive_failed_or_cancelled: u32,
}

impl SessionConnection {
    fn new(connection: Connection) -> Self {
        Self {
            connection,
            redial_attempts: 0,
            redial_successes: 0,
            redial_failures: 0,
            consecutive_failed_or_cancelled: 0,
        }
    }

    fn observation(&self) -> Value {
        let mut sample = connection_observation(&self.connection);
        sample["reconnect"] = json!({
            "connection_generation": self.redial_successes,
            "attempts": self.redial_attempts,
            "successes": self.redial_successes,
            "failures": self.redial_failures,
            // Cancellation can occur at an independent caller deadline.
            "incomplete": self.redial_attempts.saturating_sub(
                self.redial_successes.saturating_add(self.redial_failures)
            ),
            "closed": self.connection.close_reason().is_some(),
        });
        sample
    }
}

// Give a transiently unavailable path time to recover without extending
// the stream or handshake deadlines. The first redial remains immediate.
fn reconnect_delay(previous_failures: u32) -> Duration {
    Duration::from_secs(match previous_failures {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    })
}

#[derive(Clone)]
pub struct Peer(Arc<Session>);

pub(crate) struct PeerObservation(Weak<Session>);

impl PeerObservation {
    pub(crate) fn sample(&self) -> Option<Value> {
        let session = self.0.upgrade()?;
        let connection = session.connection.try_lock().ok()?;
        Some(connection.observation())
    }
}

// Diagnostic endpoint grouping is process-local and bounded. Never expose a
// URL, hash of a guessable URL, address, peer ID or cross-process identifier.
// Distinct slots are distinct observed relay endpoints, not proof of distinct
// upstream ISPs, last-mile links or independent physical capacity.
const MAX_OBSERVED_RELAY_ENDPOINTS: usize = 64;

#[derive(Default)]
struct RelayEndpointSlots {
    slots: BTreeMap<RelayUrl, u8>,
}
impl RelayEndpointSlots {
    fn slot(&mut self, url: &RelayUrl) -> Option<u8> {
        if let Some(&slot) = self.slots.get(url) {
            return Some(slot);
        }
        if self.slots.len() >= MAX_OBSERVED_RELAY_ENDPOINTS {
            return None;
        }
        let slot = u8::try_from(self.slots.len()).ok()?;
        self.slots.insert(url.clone(), slot);
        Some(slot)
    }
}

fn relay_endpoint_slot(url: &RelayUrl) -> Option<u8> {
    static SLOTS: OnceLock<StdMutex<RelayEndpointSlots>> = OnceLock::new();
    SLOTS
        .get_or_init(|| StdMutex::new(RelayEndpointSlots::default()))
        .lock()
        .ok()?
        .slot(url)
}

/// Snapshot only anonymized QUIC counters, never the remote address or identity.
pub(crate) fn connection_observation(connection: &Connection) -> Value {
    let stats = connection.stats();
    let paths = connection.paths();
    let mut counts = [0u64; 3];
    let mut selected = None;
    for path in paths.iter() {
        let kind = match path.remote_addr() {
            TransportAddr::Ip(a) if a.is_ipv4() => {
                counts[0] += 1;
                "direct_ipv4"
            }
            TransportAddr::Ip(_) => {
                counts[1] += 1;
                "direct_ipv6"
            }
            TransportAddr::Relay(_) => {
                counts[2] += 1;
                "relay"
            }
            _ => "unknown",
        };
        if path.is_selected() {
            let sample = path.stats();
            let relay_slot = match path.remote_addr() {
                TransportAddr::Relay(url) => relay_endpoint_slot(url),
                _ => None,
            };
            selected = Some(
                json!({"kind":kind,"relay_endpoint_slot":relay_slot,"rtt_ms":sample.rtt.as_millis() as u64,
                    "cwnd_bytes":sample.cwnd,"bandwidth_estimate_bps":sample.bandwidth_estimate,
                    "mtu_bytes":sample.current_mtu,"congestion_events":sample.congestion_events,
                    "sent_packets":sample.sent_packets,"lost_packets":sample.lost_packets,
                    "quic_rx_bytes":sample.udp_rx.bytes,"quic_tx_bytes":sample.udp_tx.bytes}),
            );
        }
    }
    // Counts and QUIC datagram statistics are not verified payload bytes
    // or physical wire bytes; the selected path may change or disappear.
    json!({"direct_ipv4_paths":counts[0],"direct_ipv6_paths":counts[1],
            "relay_paths":counts[2],"selected":selected,
            "connection_quic_rx_bytes":stats.udp_rx.bytes,"connection_quic_tx_bytes":stats.udp_tx.bytes,
            "connection_sent_packets":stats.sent_packets,"connection_lost_packets":stats.lost_packets})
}

impl Peer {
    pub(crate) fn observation(&self) -> PeerObservation {
        PeerObservation(Arc::downgrade(&self.0))
    }

    pub fn route(&self) -> String {
        let Ok(connection) = self.0.connection.try_lock() else {
            return "unknown".to_owned();
        };
        match connection
            .connection
            .paths()
            .iter()
            .find(|p| p.is_selected())
        {
            Some(p) if p.is_ip() => "direct",
            Some(p) if p.is_relay() => "relay",
            _ => "unknown",
        }
        .to_owned()
    }

    // Local download pacing may leave a session unused beyond the seeder's
    // idle timeout. Only reconnect under the lock, never hold it during I/O on
    // an existing stream. Concurrent downloads share the new connection.
    async fn connection(&self) -> Result<Connection> {
        let mut current = self.0.connection.lock().await;
        if current.connection.close_reason().is_some() {
            let delay = reconnect_delay(current.consecutive_failed_or_cancelled);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            current.redial_attempts = current.redial_attempts.saturating_add(1);
            current.consecutive_failed_or_cancelled =
                current.consecutive_failed_or_cancelled.saturating_add(1);
            match self.0.node.dial(&self.0.addr).await {
                Ok(connection) => {
                    current.connection = connection;
                    current.redial_successes = current.redial_successes.saturating_add(1);
                    current.consecutive_failed_or_cancelled = 0;
                }
                Err(error) => {
                    current.redial_failures = current.redial_failures.saturating_add(1);
                    return Err(error);
                }
            }
        }
        Ok(current.connection.clone())
    }

    pub async fn get(&self, cap: &str, piece: Option<u32>) -> Result<Vec<u8>> {
        self.get_observed(cap, piece, None).await
    }

    /// Observe positive application body reads before length and checksum
    /// verification. Counts may include rejected or retried bytes, not packets.
    pub async fn get_observed(
        &self,
        cap: &str,
        piece: Option<u32>,
        payload: Option<&(dyn Fn(usize) + Send + Sync)>,
    ) -> Result<Vec<u8>> {
        ensure!(valid_cap(cap), "invalid P2P capability");
        timeout(TRANSFER, async {
            let connection = timeout(IDLE, self.connection())
                .await
                .context(RecoverablePeerStream)?
                .context(RecoverablePeerStream)?;
            let (mut send, recv) = timeout(IDLE, connection.open_bi())
                .await
                .context(RecoverablePeerStream)?
                .context(RecoverablePeerStream)?;
            send.write_all(cap.as_bytes())
                .await
                .context(RecoverablePeerStream)?;
            if let Some(index) = piece {
                send.write_all(&index.to_be_bytes())
                    .await
                    .context(RecoverablePeerStream)?;
            }
            send.finish().context(RecoverablePeerStream)?;
            receive(recv, piece, payload).await
        })
        .await
        .context("peer response timed out")
        .context(RecoverablePeerStream)?
    }
}

async fn receive(
    mut recv: RecvStream,
    piece: Option<u32>,
    payload: Option<&(dyn Fn(usize) + Send + Sync)>,
) -> Result<Vec<u8>> {
    let mut remaining = TRANSFER.as_secs() / HEARTBEAT.as_secs();
    loop {
        let mut status = [0];
        timeout(IDLE, recv.read_exact(&mut status))
            .await
            .context("peer inactive")
            .context(RecoverablePeerStream)?
            .context(RecoverablePeerStream)?;
        match status[0] {
            READY => break,
            PENDING if remaining > 0 => remaining -= 1,
            DENIED => {
                return Err(crate::diagnostics::DeploymentCode::SourceRefused
                    .error("peer declined this request"));
            }
            _ => bail!("invalid peer response"),
        }
    }
    let limit = response_limit(piece);
    let initial = if piece.is_some() { limit } else { 64 << 10 };
    read_body(
        recv,
        limit,
        initial,
        payload,
        piece.map(|_| PIECE_BODY_DEADLINE),
    )
    .await
}

// Keep length and checksum verification independent of transport deadlines.
// Timeout drops the unfinished receive stream, cancelling that request.
async fn read_body(
    reader: impl AsyncRead + Unpin,
    limit: usize,
    initial: usize,
    payload: Option<&(dyn Fn(usize) + Send + Sync)>,
    deadline: Option<Duration>,
) -> Result<Vec<u8>> {
    let body_read = async {
        // One extra byte detects oversized responses without waiting for FIN.
        let mut body = reader.take(limit as u64 + 1);
        let mut data = Vec::with_capacity(initial + 1);
        loop {
            let bytes = timeout(IDLE, body.read_buf(&mut data))
                .await
                .context("peer stalled")
                .context(RecoverablePeerStream)?
                .context(RecoverablePeerStream)?;
            if bytes == 0 {
                break;
            }
            if let Some(observe) = payload {
                observe(bytes);
            }
            ensure!(data.len() <= limit, "oversized peer response");
        }
        Ok(data)
    };
    if let Some(duration) = deadline {
        timeout(duration, body_read)
            .await
            .context(PeerPieceBodyDeadline)
            .context(RecoverablePeerStream)?
    } else {
        body_read.await
    }
}

fn valid_cap(cap: &str) -> bool {
    cap.len() == CAP_LEN
        && cap
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// The request is a 64-byte hex capability optionally followed by one big-endian
// u32 piece index. FIN delimits the request. The response has zero or more
// PENDING bytes, then DENIED or READY and data up to FIN. Never forward local
// errors (e.g. file names) to remote peers.
fn decode(request: &[u8]) -> Result<(&str, Option<u32>)> {
    let (cap, index) = request
        .split_at_checked(CAP_LEN)
        .context("short capability")?;
    let cap = std::str::from_utf8(cap)?;
    ensure!(valid_cap(cap), "malformed capability");
    let piece = if index.is_empty() {
        None
    } else {
        Some(u32::from_be_bytes(index.try_into()?))
    };
    Ok((cap, piece))
}

async fn answer(
    service: Service,
    observation: Arc<UploadSession>,
    slots: Arc<Semaphore>,
    send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let mut response = ResponseStream::new(send);
    let request = timeout(Duration::from_secs(5), recv.read_to_end(CAP_LEN + 4)).await??;
    let (cap, piece) = decode(&request)?;
    // Admission and bandwidth pacing can take longer than the inactivity
    // timeout. Keep this single future alive across heartbeats. A STOP_SENDING
    // or a lost connection immediately cancels it and frees the upload slot.
    let prepare = async {
        let permit = slots.acquire().await?;
        let data = service.serve(cap, piece).await?;
        ensure!(data.len() <= response_limit(piece), "oversized object");
        Ok::<_, anyhow::Error>((permit, data))
    };
    let stopped = response.stream.stopped();
    tokio::pin!(prepare, stopped);
    let prepared = loop {
        tokio::select! {
            biased;
            _ = &mut stopped => return Ok(()),
            result = &mut prepare => break result,
            _ = tokio::time::sleep(HEARTBEAT) => {
                timeout(IDLE, response.stream.write_all(&[PENDING])).await??;
            }
        }
    };
    let Ok((_permit, data)) = prepared else {
        timeout(IDLE, response.stream.write_all(&[DENIED])).await??;
        response.finish()?;
        return Ok(());
    };
    // Register anonymous observations only after an authorized request has
    // actually produced the authenticated table or piece, not on handshake.
    let mut piece_observation = if piece.is_some() {
        Some(observation.begin_piece(data.len() as u64))
    } else {
        observation.authorized_table();
        None
    };
    let ready_at = tokio::time::Instant::now();
    timeout(IDLE, response.stream.write_all(&[READY])).await??;
    // Ownership of the object moves to QUIC without copying the whole piece.
    let mut chunks = &mut [data.into()][..];
    while !chunks.is_empty() {
        timeout(IDLE, response.stream.write_many_chunks(&mut chunks)).await??;
    }
    response.finish()?;
    if let Some(piece) = &mut piece_observation {
        piece.submitted();
    }
    // Keep the upload slot until the receiver acknowledges or cancels.
    // NOQ returns None only after all stream bytes were transport-ACKed;
    // Some(code) is STOP_SENDING. Neither proves application checksum/commit.
    let deadline = if piece.is_some() {
        ready_at + PIECE_ACK_DEADLINE
    } else {
        tokio::time::Instant::now() + IDLE
    };
    match tokio::time::timeout_at(deadline, stopped).await {
        Ok(Ok(None)) => {
            if let Some(piece) = &mut piece_observation {
                piece.transport_acked();
            }
        }
        Ok(Ok(Some(_))) => {
            if let Some(piece) = &mut piece_observation {
                piece.peer_stopped();
            }
        }
        Ok(Err(error)) => {
            if let Some(piece) = &mut piece_observation {
                piece.ack_wait_error();
            }
            return Err(error.into());
        }
        Err(error) => {
            if let Some(piece) = &mut piece_observation {
                piece.ack_wait_timeout();
            }
            return Err(error.into());
        }
    }
    Ok(())
}

async fn serve_connection(conn: Connection, service: Service, slots: Arc<Semaphore>) {
    let observation = service.upload_session(conn.clone());
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _ = streams.join_next(), if !streams.is_empty() => {}
            incoming = conn.accept_bi(), if streams.len() < PER_CONNECTION => {
                let Ok((send, recv)) = incoming else { break };
                let request = answer(service.clone(), observation.clone(), slots.clone(), send, recv);
                streams.spawn(timeout(TRANSFER, request));
            }
            _ = tokio::time::sleep(Duration::from_secs(90)), if streams.is_empty() => break,
        }
    }
    conn.close(0u32.into(), b"session ended");
}

async fn accept(endpoint: Endpoint, service: Service) {
    let mut sessions = JoinSet::new();
    let slots = Arc::new(Semaphore::new(MAX_UPLOADS));
    loop {
        tokio::select! {
            _ = sessions.join_next(), if !sessions.is_empty() => {}
            attempt = endpoint.accept() => {
                let Some(attempt) = attempt else { break };
                if sessions.len() >= MAX_PEERS {
                    attempt.refuse();
                    continue;
                }
                let service = service.clone();
                let slots = slots.clone();
                sessions.spawn(async move {
                    if let Ok(Ok(conn)) = timeout(HANDSHAKE, attempt).await {
                        serve_connection(conn, service, slots).await;
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sender_cc_requires_explicit_direct_only_opt_in() {
        assert_eq!(
            super::SenderCc::parse("cubic", true).unwrap(),
            super::SenderCc::Cubic
        );
        assert_eq!(
            super::SenderCc::parse("bbr3", false).unwrap(),
            super::SenderCc::Bbr3
        );
        assert!(super::SenderCc::parse("bbr3", true).is_err());
        assert!(super::SenderCc::parse("unknown", false).is_err());
        assert_eq!(
            super::PIECE_ACK_DEADLINE - super::PIECE_BODY_DEADLINE,
            super::IDLE
        );
    }

    use super::*;
    #[test]
    fn relay_endpoint_slots_group_only_locally_and_saturate_without_reuse() -> Result<()> {
        let mut slots = RelayEndpointSlots::default();
        let a: RelayUrl = "https://a.example/".parse()?;
        let b: RelayUrl = "https://b.example/".parse()?;
        assert_eq!(slots.slot(&a), Some(0));
        assert_eq!(slots.slot(&b), Some(1));
        assert_eq!(slots.slot(&a), Some(0));
        for i in 2..MAX_OBSERVED_RELAY_ENDPOINTS {
            let url: RelayUrl = format!("https://relay-{i}.example/").parse()?;
            assert_eq!(slots.slot(&url), Some(i as u8));
        }
        let overflow: RelayUrl = "https://overflow.example/".parse()?;
        assert_eq!(slots.slot(&overflow), None);
        assert_eq!(slots.slot(&a), Some(0));
        assert_eq!(slots.slots.len(), MAX_OBSERVED_RELAY_ENDPOINTS);
        // No slot is an address; numbering has no cross-process meaning.
        let mut another_observer = RelayEndpointSlots::default();
        assert_eq!(another_observer.slot(&b), Some(0));
        Ok(())
    }

    #[test]
    fn private_relay_dial_errors_do_not_reflect_remote_text() {
        let error = redact_owner_relay_failure::<()>(
            Err(anyhow::anyhow!("synthetic-reflected-authorization")),
            true,
        )
        .unwrap_err();
        assert_eq!(format!("{error:#}"), "owner relay peer connection failed");
        let ordinary =
            redact_owner_relay_failure::<()>(Err(anyhow::anyhow!("ordinary-peer-error")), false)
                .unwrap_err();
        assert_eq!(format!("{ordinary:#}"), "ordinary-peer-error");
    }

    #[test]
    fn private_relay_auth_is_exact_and_fail_closed() -> Result<()> {
        let first = "https://owner-a.example/";
        let second = "https://owner-b.example/";
        let urls = format!("{first},{second}");
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let good = serde_json::to_vec(&json!([
            {"url": first, "token": a},
            {"url": second, "token": b}
        ]))?;
        let RelayMode::Custom(map) =
            configured_relay_mode_with_auth(true, Some(&urls), Some(&good))?
        else {
            panic!("expected custom mode");
        };
        assert!(map.len() == 2);
        assert!(
            map.get(&first.parse()?)
                .and_then(|c| c.auth_token.clone())
                .as_deref()
                == Some(a.as_str())
        );
        assert!(
            map.get(&second.parse()?)
                .and_then(|c| c.auth_token.clone())
                .as_deref()
                == Some(b.as_str())
        );
        assert!(configured_relay_mode_with_auth(true, None, Some(&good)).is_err());
        assert!(configured_relay_mode_with_auth(false, Some(&urls), Some(&good)).is_err());
        for bad in [
            json!([{"url": first, "token": a}]),
            json!([{"url": first, "token": a}, {"url": first, "token": b}]),
            json!([{"url": first, "token": a}, {"url": "https://outside.example/", "token": b}]),
            json!([{"url": first, "token": "short"}, {"url": second, "token": b}]),
            json!([{"url": first, "token": a, "unknown": true}, {"url": second, "token": b}]),
        ] {
            let raw = serde_json::to_vec(&bad)?;
            assert!(configured_relay_mode_with_auth(true, Some(&urls), Some(&raw)).is_err());
        }
        let RelayMode::Custom(no_auth) = configured_relay_mode_with_auth(true, Some(&urls), None)?
        else {
            panic!("expected custom mode");
        };
        assert!(
            no_auth
                .relays::<Vec<_>>()
                .iter()
                .all(|c| c.auth_token.is_none())
        );
        Ok(())
    }

    #[cfg(all(unix, feature = "inference"))]
    #[test]
    fn private_relay_auth_file_refuses_public_and_alias_links() -> Result<()> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
        let root = tempfile::tempdir()?;
        let auth = root.path().join("auth.json");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&auth)?;
        f.write_all(b"synthetic-only")?;
        drop(f);
        assert!(read_owner_relay_auth(&auth)? == b"synthetic-only");
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o644))?;
        assert!(read_owner_relay_auth(&auth).is_err());
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600))?;
        let alias = root.path().join("alias");
        symlink(&auth, &alias)?;
        assert!(read_owner_relay_auth(&alias).is_err());
        fs::hard_link(&auth, root.path().join("hard"))?;
        assert!(read_owner_relay_auth(&auth).is_err());
        Ok(())
    }

    #[cfg(all(windows, feature = "inference"))]
    #[test]
    fn private_relay_auth_file_uses_protected_native_handle() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().canonicalize()?.join("relay-auth");
        let guard = cigar_windows_ipc::PrivateStorageDirectory::open(&root, true)?;
        let file = guard.path().join("owner.json");
        let mut handle = cigar_windows_ipc::create_owner_only_credential_file(&file)?;
        handle.write_all(b"synthetic-only")?;
        drop(handle);
        assert!(read_owner_relay_auth(&file)? == b"synthetic-only");
        Ok(())
    }

    #[test]
    fn stable_identity_does_not_replace_damaged_keys() -> Result<()> {
        let root = tempfile::tempdir()?;
        let first = identity(root.path())?.public();
        assert_eq!(identity(root.path())?.public(), first);
        fs::write(root.path().join("identity.key"), b"corrupt")?;
        assert!(identity(root.path()).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn receiver_endpoint_dials_but_rejects_incoming_and_uses_fresh_identity() -> Result<()> {
        let receiver = Node::bind_receive_only(RelayMode::Disabled).await?;
        let outsider = Node::bind_receive_only(RelayMode::Disabled).await?;
        assert_ne!(receiver.address().id, outsider.address().id);
        assert!(receiver.0.listener.is_none());
        let seed = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let seed_addr = EndpointAddr::new(seed.id()).with_ip_addr(
            seed.bound_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv4)
                .context("seed socket")?,
        );
        let (outbound, incoming) = tokio::join!(receiver.connect(seed_addr), async {
            let attempt = timeout(HANDSHAKE, seed.accept())
                .await?
                .context("seed acceptance")?;
            Ok::<_, anyhow::Error>(timeout(HANDSHAKE, attempt).await??)
        });
        let _outbound = outbound?;
        let _incoming = incoming?;
        // Independent endpoint with the same ALPN cannot initiate an upload
        // session at the receiver. No accept task or advertised ALPN exists.
        let receiver_addr = EndpointAddr::new(receiver.address().id).with_ip_addr(SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            receiver
                .0
                .endpoint
                .bound_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv4)
                .context("receiver socket")?
                .port(),
        ));
        assert!(outsider.connect(receiver_addr).await.is_err());
        Ok(())
    }

    #[test]
    fn reconnect_backoff_is_bounded() {
        assert_eq!(reconnect_delay(0), Duration::ZERO);
        assert_eq!(reconnect_delay(1), Duration::from_secs(1));
        assert_eq!(reconnect_delay(2), Duration::from_secs(2));
        assert_eq!(reconnect_delay(3), Duration::from_secs(4));
        assert_eq!(reconnect_delay(u32::MAX), Duration::from_secs(4));
    }

    #[tokio::test]
    async fn closed_peer_redials_and_keeps_anonymous_generation() -> Result<()> {
        let receiver = Node::bind_receive_only(RelayMode::Disabled).await?;
        let seed = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let target = EndpointAddr::new(seed.id()).with_ip_addr(
            seed.bound_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv4)
                .context("seed socket")?,
        );
        let (peer, incoming) = tokio::join!(receiver.connect(target), async {
            let attempt = timeout(HANDSHAKE, seed.accept())
                .await?
                .context("seed acceptance")?;
            Ok::<_, anyhow::Error>(timeout(HANDSHAKE, attempt).await??)
        });
        let peer = peer?;
        let incoming = incoming?;
        let observer = peer.observation();
        assert_eq!(
            observer.sample().context("initial sample")?["reconnect"]["attempts"],
            0
        );
        peer.connection()
            .await?
            .close(0u32.into(), b"synthetic close");
        drop(incoming);

        let cap = "a".repeat(CAP_LEN);
        let (body, incoming) = tokio::join!(peer.get(&cap, Some(0)), async {
            let attempt = timeout(HANDSHAKE, seed.accept())
                .await?
                .context("redial acceptance")?;
            let incoming = timeout(HANDSHAKE, attempt).await??;
            let (mut send, mut recv) = timeout(IDLE, incoming.accept_bi()).await??;
            let request = timeout(IDLE, recv.read_to_end(CAP_LEN + 4)).await??;
            ensure!(
                request.len() == CAP_LEN + 4 && &request[..CAP_LEN] == cap.as_bytes(),
                "synthetic capability"
            );
            ensure!(request[CAP_LEN..] == [0; 4], "synthetic piece");
            send.write_all(&[READY]).await?;
            send.write_all(b"reconnected").await?;
            send.finish()?;
            Ok::<_, anyhow::Error>(incoming)
        });
        assert_eq!(body?, b"reconnected");
        let incoming = incoming?;
        let sample = observer.sample().context("redial sample")?;
        assert_eq!(sample["reconnect"]["connection_generation"], 1);
        assert_eq!(sample["reconnect"]["attempts"], 1);
        assert_eq!(sample["reconnect"]["successes"], 1);
        assert_eq!(sample["reconnect"]["failures"], 0);
        assert_eq!(sample["reconnect"]["incomplete"], 0);

        // A new connection does not bypass the per-request capability
        // check. A rejection must remain terminal rather than retryable.
        let (denied, response) = tokio::join!(peer.get(&cap, Some(1)), async {
            let (mut send, mut recv) = timeout(IDLE, incoming.accept_bi()).await??;
            let _ = timeout(IDLE, recv.read_to_end(CAP_LEN + 4)).await??;
            send.write_all(&[DENIED]).await?;
            send.finish()?;
            Ok::<_, anyhow::Error>(())
        });
        response?;
        let error = denied.expect_err("capability denied");
        assert_eq!(
            crate::diagnostics::DeploymentCode::observed(
                &error,
                crate::diagnostics::DeploymentCode::NoSource
            ),
            crate::diagnostics::DeploymentCode::SourceRefused
        );
        assert!(error.downcast_ref::<RecoverablePeerStream>().is_none());
        assert_eq!(
            observer.sample().context("denial sample")?["reconnect"]["attempts"],
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn unfinished_response_resets_instead_of_clean_fin() -> Result<()> {
        let seed = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let target = EndpointAddr::new(seed.id()).with_ip_addr(
            seed.bound_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv4)
                .context("seed socket")?,
        );
        let client = Node::bind_receive_only(RelayMode::Disabled).await?;
        let (outbound, incoming) = tokio::join!(client.connect(target), async {
            let attempt = timeout(HANDSHAKE, seed.accept())
                .await?
                .context("seed acceptance")?;
            Ok::<_, anyhow::Error>(timeout(HANDSHAKE, attempt).await??)
        });
        let connection = outbound?.connection().await?;
        let incoming = incoming?;
        for abandoned in [true, false] {
            let (mut request, mut recv) = connection.open_bi().await?;
            request.write_all(b"fixture").await?;
            request.finish()?;
            let (send, mut r) = incoming.accept_bi().await?;
            assert_eq!(r.read_to_end(16).await?, b"fixture");
            {
                let mut response = ResponseStream::new(send);
                response.stream.write_all(b"partial").await?;
                if !abandoned {
                    response.finish()?;
                }
            }
            let actual = timeout(IDLE, recv.read_to_end(16)).await?;
            if abandoned {
                assert!(
                    actual.is_err(),
                    "cancelled send must not appear as clean EOF"
                );
            } else {
                assert_eq!(actual?, b"partial");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn piece_body_deadline_bounds_continuous_slow_payload() -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncWriteExt, duplex};
        let (mut writer, reader) = duplex(64);
        let observed = AtomicU64::new(0);
        let observe = |bytes: usize| {
            observed.fetch_add(bytes as u64, Ordering::Relaxed);
        };
        let producer = tokio::spawn(async move {
            loop {
                if writer.write_all(&[42]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        // Every read has data well inside the idle budget, but the body
        // never completes. Exercise the actual production body reader.
        let result = timeout(
            Duration::from_secs(3),
            read_body(
                reader,
                4096,
                4096,
                Some(&observe),
                Some(Duration::from_millis(300)),
            ),
        )
        .await;
        producer.abort();
        let error = result?.expect_err("partial trickle must not be accepted");
        assert!(observed.load(Ordering::Relaxed) > 0);
        assert!(error.downcast_ref::<RecoverablePeerStream>().is_some());
        assert!(error.downcast_ref::<PeerPieceBodyDeadline>().is_some());
        assert!(format!("{error:#}").contains("peer piece body deadline exceeded"));

        // Complete exact data still succeeds and oversized frames remain fatal.
        for (bytes, limit) in [(b"abc".as_slice(), 3), (b"abcd".as_slice(), 3)] {
            let (mut writer, reader) = duplex(64);
            writer.write_all(bytes).await?;
            writer.shutdown().await?;
            let complete =
                read_body(reader, limit, limit, None, Some(Duration::from_secs(1))).await;
            if bytes.len() == limit {
                assert_eq!(complete?, bytes);
            } else {
                let error = complete.expect_err("oversize must remain rejected");
                assert!(error.downcast_ref::<RecoverablePeerStream>().is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn custom_relays_are_explicit_bounded_and_owner_allowlisted() -> Result<()> {
        assert_eq!(configured_relay_mode(false, None)?, RelayMode::Disabled);
        assert_eq!(configured_relay_mode(true, None)?, RelayMode::Default);
        assert!(configured_relay_mode(false, Some("https://relay.example/")).is_err());
        for invalid in [
            "",
            " ",
            "https://relay.example/,",
            "ftp://relay.example/",
            "http://relay.example:3340/",
            "http://localhost:3340/",
            "http://127.0.0.1/",
            "http://127.0.0.1:0/",
            "https://name:secret@relay.example/",
            "https://relay.example/private/",
            "https://relay.example/?secret=x",
            "https://relay.example/#secret",
            "https://relay.example/,https://relay.example",
        ] {
            assert!(
                configured_relay_mode(true, Some(invalid)).is_err(),
                "accepted invalid relay config"
            );
        }
        let too_many = (1..=9)
            .map(|n| format!("https://relay{n}.example/"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(configured_relay_mode(true, Some(&too_many)).is_err());
        let map =
            configured_relay_mode(true, Some("https://relay.example/, http://127.0.0.1:3340/"))?
                .relay_map();
        assert_eq!(map.len(), 2);
        assert!(configured_relay_mode(true, Some("http://[::1]:3340/")).is_ok());
        let id = SecretKey::generate().public();
        let trusted: RelayUrl = "https://relay.example/".parse()?;
        let local: RelayUrl = "http://127.0.0.1:3340/".parse()?;
        let rejected: RelayUrl = "https://other.example/".parse()?;
        for url in [trusted, local] {
            let addr = EndpointAddr::new(id).with_relay_url(url);
            assert_eq!(checked_destination(addr.clone(), &map)?, addr);
        }
        assert!(
            checked_destination(EndpointAddr::new(id).with_relay_url(rejected.clone()), &map)
                .is_err()
        );
        let addr = EndpointAddr::new(id)
            .with_relay_url(rejected)
            .with_ip_addr("127.0.0.1:2345".parse()?);
        let filtered = checked_destination(addr, &map)?;
        assert_eq!(filtered.ip_addrs().count(), 1);
        assert_eq!(filtered.relay_urls().count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn forced_receiver_has_no_bound_ip_transport() -> Result<()> {
        // Keep the fixture port owned by this test; no external relay access.
        let socket = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let url = format!("http://127.0.0.1:{}/", socket.local_addr()?.port());
        let relay = configured_relay_mode(true, Some(&url))?;
        let node = Node::bind_receive_only_with_policy(relay, true).await?;
        assert!(node.0.endpoint.bound_sockets().is_empty());
        assert!(node.address().ip_addrs().next().is_none());
        assert!(node.0.listener.is_none());
        assert!(node.0.relay_only);
        Ok(())
    }

    #[test]
    fn forced_relay_rejects_direct_or_unapproved_ticket_paths() -> Result<()> {
        let id = SecretKey::generate().public();
        let mode = configured_relay_mode(true, Some("https://relay.example/"))?;
        let allowed = mode.relay_map();
        let approved: RelayUrl = "https://relay.example/".parse()?;
        let rejected: RelayUrl = "https://other.example/".parse()?;
        let ip = "127.0.0.1:2345".parse()?;
        let direct = EndpointAddr::new(id).with_ip_addr(ip);
        assert!(checked_destination_with_policy(direct.clone(), &allowed, true).is_err());
        let mixed = direct.clone().with_relay_url(rejected);
        assert!(checked_destination_with_policy(mixed, &allowed, true).is_err());
        let valid = direct.with_relay_url(approved.clone());
        let result = checked_destination_with_policy(valid.clone(), &allowed, true)?;
        assert_eq!(result.ip_addrs().count(), 0);
        assert_eq!(result.relay_urls().collect::<Vec<_>>(), vec![&approved]);
        assert_eq!(checked_destination(valid.clone(), &allowed)?, valid);
        Ok(())
    }

    #[test]
    fn reject_malformed_frames_and_invalid_target_urls() -> Result<()> {
        let cap = "0".repeat(CAP_LEN);
        assert_eq!(decode(cap.as_bytes())?, (cap.as_str(), None));
        let mut request = cap.into_bytes();
        request.extend_from_slice(&1234_u32.to_be_bytes());
        assert_eq!(decode(&request)?.1, Some(1234));
        assert!(decode(&request[..66]).is_err());
        request[32] = 0;
        assert!(decode(&request).is_err());

        let id = SecretKey::generate().public();
        let url = RelayMode::Default.relay_map().urls::<Vec<_>>().remove(0);
        let known = EndpointAddr::new(id).with_relay_url(url);
        assert!(checked_destination(known.clone(), &RelayMap::empty()).is_err());
        assert_eq!(
            checked_destination(known.clone(), &RelayMode::Default.relay_map())?,
            known
        );
        let address = EndpointAddr::new(id).with_relay_url("https://127.0.0.1/".parse()?);
        assert!(checked_destination(address.clone(), &RelayMode::Default.relay_map()).is_err());
        let address = address.with_ip_addr("127.0.0.1:2222".parse()?);
        for allowed in [RelayMode::Default.relay_map(), RelayMap::empty()] {
            let permitted = checked_destination(address.clone(), &allowed)?;
            assert!(permitted.relay_urls().next().is_none());
            assert_eq!(permitted.ip_addrs().count(), 1);
        }
        Ok(())
    }
}
