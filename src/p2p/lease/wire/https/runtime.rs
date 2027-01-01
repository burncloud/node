//! Owner-local, default-off receive command. Registration and task delivery
//! remain external: this process never creates or upgrades its own authority.
use super::*;
use crate::{
    external_engine::install::{self, AuthorizedCudaStage},
    p2p::lease::Session,
    store::{PreparedNewManifest, Store},
};
use std::{
    fs::File,
    io::{BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};
use tokio::io::AsyncReadExt;

const ALIAS: &str = "burncloud-qwen3:4b-q4km";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuer {
    schema: u64,
    origin: String,
    ca_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema: u64,
    device_public_key: String,
    task: u64,
    scope: Scope,
}

fn canonical<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes: [u8; N] = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow::anyhow!("invalid enrollment encoding"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid enrollment length"))?;
    ensure!(
        URL_SAFE_NO_PAD.encode(bytes) == value,
        "noncanonical enrollment"
    );
    Ok(bytes)
}
fn decode_enrollment(
    record: &Enrollment,
    issuer: Issuer,
    ca: Certificate,
    key: iroh::SecretKey,
) -> Result<Trust> {
    ensure!(
        record.schema == 1
            && issuer.schema == 1
            && key.public().as_bytes() == &canonical::<32>(&record.device_public_key)?,
        "enrollment key or schema mismatch"
    );
    let scope = AssignmentScope {
        account: canonical(&record.scope.account)?,
        workload: canonical(&record.scope.workload)?,
        device: canonical(&record.scope.device)?,
        assignment_epoch: record.scope.assignment_epoch,
        deployment_generation: record.scope.deployment_generation,
        intent: canonical(&record.scope.intent)?,
        artifact_manifest: canonical(&record.scope.artifact_manifest)?,
    };
    let binding = Binding {
        scope: scope.clone(),
        challenge: [1; 32],
    };
    Contract::new(&issuer.origin, record.task, &binding)?;
    Ok(Trust {
        origin: issuer.origin,
        authority_ca: ca,
        device_key: key,
        task: record.task,
        scope,
    })
}

#[cfg(windows)]
fn private_file(root: &Path, leaf: &str) -> Result<File> {
    let directory = cigar_windows_ipc::PrivateStorageDirectory::open(root, false)?;
    directory.verify()?;
    Ok(cigar_windows_ipc::open_owner_only_credential_file(
        &directory.path().join(leaf),
    )?)
}
#[cfg(unix)]
fn private_file(root: &Path, leaf: &str) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use std::{os::unix::fs::MetadataExt, path::Component};
    ensure!(root.is_absolute(), "enrollment path not absolute");
    let owner = rustix::process::getuid().as_raw();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = File::from(open("/", flags, Mode::empty())?);
    for component in root.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            Component::Prefix(_) | Component::CurDir | Component::ParentDir => {
                anyhow::bail!("invalid enrollment path")
            }
        };
        dir = File::from(openat(&dir, name, flags, Mode::empty())?);
        let m = dir.metadata()?;
        ensure!(
            (m.uid() == owner || m.uid() == 0) && m.mode() & 0o022 == 0,
            "untrusted enrollment ancestor"
        );
    }
    let m = dir.metadata()?;
    ensure!(
        m.uid() == owner && m.mode().trailing_zeros() >= 6,
        "enrollment directory not owner-private"
    );
    let f = File::from(openat(
        &dir,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.uid() == owner && m.mode().trailing_zeros() >= 6,
        "enrollment file not owner-private"
    );
    Ok(f)
}
#[cfg(not(any(unix, windows)))]
fn private_file(_: &Path, _: &str) -> Result<File> {
    anyhow::bail!("protected enrollment unavailable on this platform")
}
fn read_record(root: &Path, leaf: &str, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    private_file(root, leaf)?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= cap,
        "invalid enrollment record size"
    );
    Ok(bytes)
}
fn enrollment(root: &Path) -> Result<Trust> {
    let record: Enrollment = serde_json::from_slice(&read_record(root, "assignment.json", 8192)?)
        .map_err(|_| anyhow::anyhow!("invalid enrollment record"))?;
    let issuer: Issuer = serde_json::from_slice(&read_record(root, "issuer.json", 4096)?)
        .map_err(|_| anyhow::anyhow!("invalid issuer trust record"))?;
    let ca_bytes = read_record(root, "authority-ca.der", 16384)?;
    ensure!(
        issuer.ca_sha256 == hex::encode(Sha256::digest(&ca_bytes)),
        "approved CA pin differs"
    );
    let ca =
        Certificate::from_der(&ca_bytes).map_err(|_| anyhow::anyhow!("invalid approved CA"))?;
    let mut key = read_record(root, "device.key", 32)?;
    let parsed = <[u8; 32]>::try_from(key.as_slice());
    key.fill(0);
    let mut key = parsed.map_err(|_| anyhow::anyhow!("invalid device key"))?;
    ensure!(key != [0; 32], "invalid device key");
    let secret = iroh::SecretKey::from_bytes(&key);
    key.fill(0);
    decode_enrollment(&record, issuer, ca, secret)
}

fn confirm(word: &str, message: &str) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        "local interactive consent required"
    );
    eprint!("{message}\nType {word} to confirm: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().take(64).read_line(&mut answer)?;
    ensure!(
        answer.trim_end_matches(['\r', '\n']) == word,
        "local consent refused"
    );
    Ok(())
}
fn require_clean_policy() -> Result<()> {
    let names = [
        "BURNCLOUD_P2P",
        "BURNCLOUD_P2P_PORT",
        "BURNCLOUD_P2P_SOURCES",
        "BURNCLOUD_P2P_RELAY_URLS",
        "BURNCLOUD_P2P_RELAY_AUTH_FILE",
        "BURNCLOUD_P2P_RELAY_ONLY",
        "BURNCLOUD_P2P_AUTO_SEED_DIGESTS",
        "BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT",
        "BURNCLOUD_ENGINE_PEER_SOURCE_FILE",
        "BURNCLOUD_ENGINE_PEER_CACHE_DIR",
        "BURNCLOUD_ENGINE_PEER_POLICY",
    ];
    ensure!(
        names.iter().all(|n| crate::config::var_os(n).is_none())
            && install::startup_preference_allowed(),
        "explicit owner network or engine settings conflict with fixed deployment"
    );
    Ok(())
}
struct OwnedStore {
    path: PathBuf,
    #[cfg(windows)]
    _root: cigar_windows_ipc::PrivateStorageDirectory,
    #[cfg(windows)]
    blobs: crate::store::worker_hold::PublicationDirectory,
    #[cfg(windows)]
    manifests: crate::store::worker_hold::PublicationDirectory,
    #[cfg(windows)]
    _lock: File,
}

#[cfg(windows)]
fn own_store(root: &Path) -> Result<OwnedStore> {
    use crate::store::worker_hold::PublicationDirectory;
    use cigar_windows_ipc::PrivateStorageDirectory;
    let root = PrivateStorageDirectory::open(root, !root.try_exists()?)?;
    let path = root.path().to_path_buf();
    let blobs = path.join("blobs");
    let blobs = PublicationDirectory::open(&blobs, !blobs.try_exists()?)?;
    let manifests = path.join("manifests");
    let manifests = PublicationDirectory::open(&manifests, !manifests.try_exists()?)?;
    let lock = crate::store::cache_file::open_write(&path.join(".daemon.lock"))?;
    lock.try_lock()
        .context("model store in use; stop the local Node first")?;
    Ok(OwnedStore {
        path,
        _root: root,
        blobs,
        manifests,
        _lock: lock,
    })
}

#[cfg(not(windows))]
fn own_store(_: &Path) -> Result<OwnedStore> {
    anyhow::bail!("protected native Windows receiver storage required")
}

impl OwnedStore {
    fn publish_manifest(&self, manifest: PreparedNewManifest, deadline: Instant) -> Result<()> {
        ensure!(self.path.is_absolute(), "invalid owner store path");
        #[cfg(windows)]
        {
            self.blobs.verify()?;
            self.manifests.verify()?;
            ensure!(
                manifest.publication_parent()?.canonicalize()? == self.manifests.path(),
                "manifest destination differs from protected storage"
            );
        }
        ensure!(
            Instant::now() < deadline,
            "activation expired before manifest commit"
        );
        manifest.publish()?;
        #[cfg(windows)]
        self.manifests.verify()?;
        Ok(())
    }
}

#[derive(Serialize)]
struct Receipt {
    digest: String,
    bytes: u64,
    piece_table: String,
    origin_bytes: u64,
    peer_bytes: u64,
    reused_bytes: u64,
    verified: bool,
}
async fn verify_part(
    path: &Path,
    resource: &WireResource,
    content: &Content,
    receipt: &Value,
) -> Result<(VerifiedPart, Receipt)> {
    ensure!(
        receipt["origin_bytes"] == 0
            && receipt["total"] == resource.bytes
            && receipt["completed"] == resource.bytes
            && receipt["digest"] == resource.digest
            && receipt["peer_bytes"]
                .as_u64()
                .zip(receipt["reused_bytes"].as_u64())
                .is_some_and(|(a, b)| a.checked_add(b) == Some(resource.bytes)),
        "incomplete owned receive accounting"
    );
    verify_bytes(path, resource, content).await?;
    Ok((
        VerifiedPart {
            resource: resource.clone(),
            table: content.index.clone(),
            complete: true,
            origin_bytes: 0,
        },
        Receipt {
            digest: resource.digest.clone(),
            bytes: resource.bytes,
            piece_table: content.index.clone(),
            origin_bytes: 0,
            peer_bytes: receipt["peer_bytes"]
                .as_u64()
                .context("missing peer accounting")?,
            reused_bytes: receipt["reused_bytes"]
                .as_u64()
                .context("missing cache accounting")?,
            verified: true,
        },
    ))
}

async fn verify_bytes(path: &Path, resource: &WireResource, content: &Content) -> Result<()> {
    let file = crate::store::cache_file::open_read(path)?.context("verified resource missing")?;
    verify_open_file(file, resource, content).await
}

async fn verify_open_file(file: File, resource: &WireResource, content: &Content) -> Result<()> {
    ensure!(
        content.digest == resource.digest && content.size == resource.bytes,
        "resource identity mismatch"
    );
    content.check()?;
    let mut file = tokio::fs::File::from_std(file);
    ensure!(
        file.metadata().await?.len() == resource.bytes,
        "resource length mismatch"
    );
    let mut whole = Sha256::new();
    let mut table = Vec::new();
    for i in 0..content.pieces() {
        let (_, size) = content.span(u32::try_from(i)?)?;
        let mut bytes = vec![0; size];
        file.read_exact(&mut bytes).await?;
        whole.update(&bytes);
        table.extend_from_slice(&Sha256::digest(&bytes));
        tokio::task::yield_now().await;
    }
    let mut extra = [0];
    ensure!(
        file.read(&mut extra).await? == 0
            && format!("sha256:{:x}", whole.finalize()) == resource.digest,
        "resource final hash mismatch"
    );
    content.check_index(&table)?;
    Ok(())
}

struct Staged {
    engine: AuthorizedCudaStage,
    manifest: PreparedNewManifest,
    _lock: File,
    proof: [VerifiedPart; 3],
    receipts: [Receipt; 3],
    contents: [Content; 3],
    paths: [PathBuf; 3],
}
struct PublicationHold {
    engine: install::AuthorizedEngineHold,
    #[cfg(windows)]
    resources: Vec<crate::store::worker_hold::PrivateReadHold>,
}

impl PublicationHold {
    fn verify(&self) -> Result<()> {
        #[cfg(windows)]
        for resource in &self.resources {
            resource.verify()?;
        }
        self.engine.verify()
    }
}

#[cfg(windows)]
async fn hold_verified_resource(
    path: &Path,
    resource: &WireResource,
    content: &Content,
) -> Result<crate::store::worker_hold::PrivateReadHold> {
    let hold = crate::store::worker_hold::PrivateReadHold::open(path)?;
    verify_open_file(hold.reader()?, resource, content).await?;
    hold.verify()?;
    Ok(hold)
}

impl Staged {
    async fn reverify(&self) -> Result<PublicationHold> {
        let engine = self.engine.reverify()?;
        #[cfg(windows)]
        {
            let mut resources = Vec::new();
            for i in 0..3 {
                resources.push(
                    hold_verified_resource(
                        &self.paths[i],
                        &self.proof[i].resource,
                        &self.contents[i],
                    )
                    .await?,
                );
            }
            Ok(PublicationHold { engine, resources })
        }
        #[cfg(not(windows))]
        {
            for i in 0..3 {
                verify_bytes(&self.paths[i], &self.proof[i].resource, &self.contents[i]).await?;
            }
            Ok(PublicationHold { engine })
        }
    }

    fn preflight(&self) -> Result<()> {
        self.manifest.preflight()?;
        self.engine.preflight()
    }
    fn publish(
        self,
        hold: PublicationHold,
        deadline: Instant,
        owner: &OwnedStore,
        engine_storage: &install::AuthorizedEngineStorage,
    ) -> Result<[Receipt; 3]> {
        self.preflight()?;
        hold.verify()?;
        ensure!(Instant::now() < deadline, "activation expired");
        let installed = self.engine.publish(hold.engine, deadline, engine_storage)?;
        ensure!(
            Instant::now() < deadline,
            "activation expired before manifest publication"
        );
        #[cfg(windows)]
        for resource in &hold.resources {
            resource.verify()?;
        }
        installed.verify()?;
        ensure!(
            Instant::now() < deadline,
            "activation expired before manifest publication"
        );
        owner.publish_manifest(self.manifest, deadline)?;
        Ok(self.receipts)
    }
}

async fn stage(store: &Store, groups: Vec<Vec<String>>) -> Result<Staged> {
    let (files, resources) = fixed_resources()?;
    ensure!(
        groups.len() == 3 && groups.iter().all(|g| !g.is_empty()),
        "incomplete resource groups"
    );
    let contents = groups
        .iter()
        .map(|g| Ticket::decode(&g[0]).map(|t| t.content))
        .collect::<Result<Vec<_>>>()?;
    let engine =
        install::stage_authorized_cuda(groups[..2].iter().flatten().cloned().collect()).await?;
    ensure!(engine.receipts.len() == 2, "missing archive receipt");
    let (a, ar) = verify_part(
        &engine.archive_dir.join(&files[0].0),
        &resources[0],
        &contents[0],
        &engine.receipts[0],
    )
    .await?;
    let (b, br) = verify_part(
        &engine.archive_dir.join(&files[1].0),
        &resources[1],
        &contents[1],
        &engine.receipts[1],
    )
    .await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let links = json!(groups[2]);
    let receive = store.network.receive_model(
        store,
        ALIAS,
        &links,
        false,
        Some((&resources[2].digest, resources[2].bytes)),
        &tx,
    );
    let drain = async {
        let mut last = None::<Instant>;
        while let Some(progress) = rx.recv().await {
            if let Some(count) = progress["completed"].as_u64()
                && last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
            {
                eprintln!("Pinned model: {count}/{} bytes", resources[2].bytes);
                last = Some(Instant::now());
            }
        }
    };
    let model = tokio::select! { r=receive=>r?, ()=drain=>anyhow::bail!("model progress closed") };
    let (c, cr) = verify_part(
        &store.path(&resources[2].digest)?,
        &resources[2],
        &contents[2],
        model.accounting.as_ref().context("missing model receipt")?,
    )
    .await?;
    let manifest = store.prepare_new_manifest(model.model).await?;
    let paths = [
        engine.archive_dir.join(&files[0].0),
        engine.archive_dir.join(&files[1].0),
        store.path(&resources[2].digest)?,
    ];
    let contents = contents
        .try_into()
        .map_err(|_| anyhow::anyhow!("incomplete content table set"))?;
    Ok(Staged {
        engine,
        manifest,
        _lock: model.lock,
        proof: [a, b, c],
        receipts: [ar, br, cr],
        contents,
        paths,
    })
}

pub(in crate::p2p) async fn run() -> Result<()> {
    let home = std::env::home_dir().context("owner home unavailable")?;
    let authority = home.join(".burncloud").join("receive-authority");
    ensure!(
        std::fs::symlink_metadata(&authority)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()),
        "authorized receive disabled: independently provisioned enrollment unavailable"
    );
    ensure!(
        cfg!(all(windows, target_arch = "x86_64")),
        "fixed deployment is native Windows CUDA only"
    );
    require_clean_policy()?;
    confirm(
        "receive",
        "Receive only the three approved, independently pinned official CUDA and Qwen files? No upload, sharing or billing.",
    )?;
    let trust = enrollment(&authority).map_err(|_| {
        anyhow::anyhow!(
            "authorized receive disabled: independently provisioned enrollment unavailable"
        )
    })?;
    let root = crate::config::models()?;
    let owner = own_store(&root)?;
    let engine_storage = install::authorized_cuda_preflight(&owner.path).await?;
    let store = Store::new_authorized_receiver(owner.path.clone())?;
    store.check_destination(ALIAS, false).await?;
    let (_, fixed) = fixed_resources()?;
    let resources = fixed
        .into_iter()
        .map(|r| Resource {
            digest: r.digest,
            bytes: r.bytes,
            legacy_only: r.legacy_only,
            source_version: r.source_version,
        })
        .collect();
    let session = Session::new(trust.scope.clone(), resources)?;
    #[cfg(windows)]
    owner.blobs.verify()?;
    let mut provider = HttpsProvider::new(trust, Some(ReceiveApproval))?;
    let received =
        Box::pin(session.acquire_prepared(&mut provider, |groups| stage(&store, groups))).await;
    let result = async {
        let prepared = received?;
        confirm(
            "publish",
            "Publish these three completely verified resources for the next local Node start?",
        )?;
        let hold = prepared.prepared().reverify().await?;
        prepared.prepared().preflight()?;
        let plan = provider.activation_plan(Some(PublishApproval), &prepared.prepared().proof)?;
        let decision = match provider.activate(&plan, None).await {
            Err(e) if e.downcast_ref::<TransportLost>().is_some() => {
                provider.activate(&plan, None).await?
            }
            other => other?,
        };
        let receipts = prepared
            .publish(|staged| staged.publish(hold, decision.end, &owner, &engine_storage))?;
        Ok::<_, anyhow::Error>((decision, receipts))
    }
    .await;
    let revoked = provider.revoke().await.is_ok();
    let (decision, receipts) = result.map_err(|_| anyhow::anyhow!("authorized deployment stopped; verified cache retained; source revocation confirmed: {revoked}"))?;
    println!(
        "{}",
        json!({"result":"verified-and-published","resource_count":3,"origin_bytes":0,"shared":false,
        "model":ALIAS,"engine":"b13799","backend":"cuda13","generation":decision.activation.generation,
        "verified_receipt_digest":decision.activation.receipt,"activated_at_ms":decision.activated_at_ms,
        "resources":receipts,"source_revocation_confirmed":revoked,
        "scope":"local publication only; no GPU execution or release proof"})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::piece_layout::PieceLayout;

    #[tokio::test]
    async fn complete_receipt_rehashes_actual_bytes_and_exact_table() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("public-fixture");
        let bytes = vec![b'a'; 32];
        std::fs::write(&path, &bytes)?;
        let digest = crate::p2p::hash(&bytes);
        let table = crate::p2p::hash(&Sha256::digest(&bytes));
        let resource = WireResource {
            digest: digest.clone(),
            bytes: 32,
            legacy_only: true,
            source_version: "fixture".into(),
        };
        let mut content = Content {
            digest: digest.clone(),
            size: 32,
            index: table.clone(),
            layout: PieceLayout::Legacy4MiB,
        };
        let receipt = json!({"origin_bytes":0,"total":32,"completed":32,"digest":digest,"peer_bytes":10,"reused_bytes":22});
        assert_eq!(
            verify_part(&path, &resource, &content, &receipt)
                .await?
                .0
                .table,
            table
        );
        let mut invalid = receipt.clone();
        invalid["origin_bytes"] = json!(1);
        assert!(
            verify_part(&path, &resource, &content, &invalid)
                .await
                .is_err()
        );
        invalid = receipt.clone();
        invalid["reused_bytes"] = json!(23);
        assert!(
            verify_part(&path, &resource, &content, &invalid)
                .await
                .is_err()
        );
        content.index = crate::p2p::hash(b"wrong piece table");
        assert!(
            verify_part(&path, &resource, &content, &receipt)
                .await
                .is_err()
        );
        content.index = table;
        std::fs::write(&path, vec![b'b'; 32])?;
        assert!(
            verify_part(&path, &resource, &content, &receipt)
                .await
                .is_err()
        );
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn authorized_cold_cache_receives_and_publishes_only_while_active() -> Result<()> {
        use crate::{
            p2p::{Network, lease::AuthorizedStage, stats::Limits},
            transport::SeedTransport,
        };
        let temp = tempfile::tempdir()?;
        let seed_root = temp.path().join("seed");
        std::fs::create_dir_all(seed_root.join("blobs"))?;
        let mut seed = Network::new_engine(seed_root.clone(), false, true)?;
        let source = Arc::get_mut(&mut seed.service.0).context("fixture seed shared")?;
        source.receive_only = false;
        source.ephemeral_seed = Some(SeedTransport::PrivateIpv4(std::net::Ipv4Addr::LOCALHOST));
        source.up = Limits::new(16 * 1024 * 1024);
        let bytes = crate::store::test_gguf();
        let digest = crate::p2p::hash(&bytes);
        let size = u64::try_from(bytes.len())?;
        std::fs::write(
            seed_root
                .join("blobs")
                .join(format!("sha256-{}", raw(&digest)?)),
            &bytes,
        )?;
        let links = json!([seed.share_ephemeral_blob(&digest, size).await?]);
        let content = Ticket::decode(links[0].as_str().unwrap())?.content;
        let resource = WireResource {
            digest: digest.clone(),
            bytes: size,
            legacy_only: true,
            source_version: "fixture".into(),
        };
        let owner = own_store(&temp.path().canonicalize()?.join("cold-private"))?;
        assert!(std::fs::rename(owner.blobs.path(), owner.path.join("renamed")).is_err());
        let store = Store::new_authorized_receiver(owner.path.clone())?;
        let path = store.path(&digest)?;
        assert!(std::fs::read_dir(path.parent().unwrap())?.next().is_none());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let fetch = |size| {
            store
                .network
                .receive_model(&store, ALIAS, &links, false, Some((&digest, size)), &tx)
        };
        assert!(fetch(size + 1).await.is_err());
        assert!(store.get(ALIAS).await.is_err());
        let mut table_seen = false;
        let received = {
            let receive = fetch(size);
            tokio::pin!(receive);
            loop {
                tokio::select! {
                    result = &mut receive => break result.context("cold receiver")?,
                    p = rx.recv() => {
                        if p.context("progress closed")?["status"] == "downloading verified pieces" && !table_seen {
                            let table = std::fs::read(path.with_extension("swarm.hashes"))?;
                            assert_eq!(table, Sha256::digest(&bytes).to_vec());
                            table_seen = true;
                        }
                    }
                }
            }
        };
        assert!(table_seen);
        assert_eq!(
            std::fs::metadata(path.with_extension("swarm.task"))?.len(),
            32
        );
        assert!(!path.with_extension("swarm.hashes").exists());
        assert!(!path.with_extension("swarm.part").exists());
        let accounting = received
            .accounting
            .as_ref()
            .context("missing cold receipt")?;
        let (_, receipt) = verify_part(&path, &resource, &content, accounting).await?;
        assert_eq!(receipt.peer_bytes, size);
        assert_eq!(receipt.reused_bytes, 0);
        assert_eq!(receipt.origin_bytes, 0);
        let held = hold_verified_resource(&path, &resource, &content).await?;
        assert_eq!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .err()
                .context("writer allowed")?
                .raw_os_error(),
            Some(32)
        );
        let _lock = received.lock;
        let binding = crate::p2p::lease::tests::wire::tests::fixture_binding()?;
        for mode in ["expiry", "revoke", "success"] {
            let manifest = store.prepare_new_manifest(received.model.clone()).await?;
            assert!(store.get(ALIAS).await.is_err());
            let (publisher, notices) = status_channel(notice(&binding, 1, ProviderStatus::Active));
            let expires =
                Instant::now() + Duration::from_secs(if mode == "expiry" { 0 } else { 10 });
            if mode == "revoke" {
                assert!(publisher.publish(&notice(&binding, 1, ProviderStatus::Revoked)));
            }
            let stage = AuthorizedStage {
                value: manifest,
                binding: binding.clone(),
                generation: 1,
                expires,
                notices,
            };
            let result = stage.publish(|manifest| {
                held.verify()?;
                owner.publish_manifest(manifest, expires)
            });
            assert_eq!(result.is_ok(), mode == "success");
            assert_eq!(store.get(ALIAS).await.is_ok(), mode == "success");
        }
        assert_eq!(store.get(ALIAS).await?.digest, digest);
        assert_eq!(std::fs::read(&path)?, bytes);
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn verified_model_hold_spans_delayed_activation_and_manifest_commit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("authorized-private");
        let owner = own_store(&root)?;
        let store = Store::new_authorized_receiver(owner.path.clone())?;
        let bytes = crate::store::test_gguf();
        let digest = crate::p2p::hash(&bytes);
        let path = store.path(&digest)?;
        std::fs::write(&path, &bytes)?;
        let resource = WireResource {
            digest: digest.clone(),
            bytes: u64::try_from(bytes.len())?,
            legacy_only: true,
            source_version: "fixture".into(),
        };
        let content = Content {
            digest: digest.clone(),
            size: resource.bytes,
            index: crate::p2p::hash(&Sha256::digest(&bytes)),
            layout: PieceLayout::Legacy4MiB,
        };
        let model = crate::store::Model {
            name: ALIAS.into(),
            digest: digest.clone(),
            ..crate::store::Model::default()
        };
        let expired = store.prepare_new_manifest(model.clone()).await?;
        assert!(owner.publish_manifest(expired, Instant::now()).is_err());
        assert!(store.get(ALIAS).await.is_err());
        let staged = store.prepare_new_manifest(model).await?;
        let existing_writer = std::fs::OpenOptions::new().write(true).open(&path)?;
        assert!(
            hold_verified_resource(&path, &resource, &content)
                .await
                .is_err()
        );
        assert!(store.get(ALIAS).await.is_err());
        drop(existing_writer);
        let mut wrong = bytes.clone();
        wrong[0] ^= 1;
        std::fs::write(&path, wrong)?;
        assert!(
            hold_verified_resource(&path, &resource, &content)
                .await
                .is_err()
        );
        assert!(store.get(ALIAS).await.is_err());
        std::fs::write(&path, &bytes)?;
        let held = hold_verified_resource(&path, &resource, &content).await?;
        let other_path = path.clone();
        let other = tokio::task::spawn_blocking(move || -> Result<()> {
            let attempt = std::fs::OpenOptions::new().write(true).open(&other_path);
            assert_eq!(
                attempt
                    .err()
                    .context("writer unexpectedly opened")?
                    .raw_os_error(),
                Some(32)
            );
            assert!(std::fs::rename(&other_path, other_path.with_extension("renamed")).is_err());
            let parent = other_path.parent().context("missing fixture parent")?;
            assert!(std::fs::rename(parent, parent.with_extension("parent-renamed")).is_err());
            Ok(())
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        other.await??;
        assert!(store.get(ALIAS).await.is_err());
        held.verify()?;
        let manifests = owner.path.join("manifests");
        assert!(std::fs::rename(&manifests, manifests.with_extension("renamed")).is_err());
        owner.publish_manifest(staged, Instant::now() + Duration::from_secs(10))?;
        assert_eq!(store.get(ALIAS).await?.digest, digest);
        assert_eq!(std::fs::read(&path)?, bytes);
        drop(held);
        let writer = std::fs::OpenOptions::new().write(true).open(&path)?;
        drop(writer);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn verified_bundle_identity_survives_private_rename() -> Result<()> {
        let temp = tempfile::tempdir()?;
        install::prove_protected_bundle_rename(&temp.path().canonicalize()?.join("engine-private"))
    }

    #[test]
    fn enrollment_scope_requires_canonical_32_byte_fields() {
        let encoded = URL_SAFE_NO_PAD.encode([0x12; 32]);
        assert_eq!(canonical::<32>(&encoded).unwrap(), [0x12; 32]);
        assert!(canonical::<32>(&format!("{encoded}=")).is_err());
        assert!(canonical::<32>("wrong").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_enrollment_binds_independent_issuer_key_and_assignment() -> Result<()> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let temp = tempfile::tempdir_in(std::env::current_dir()?)?;
        let root = temp.path().canonicalize()?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        let key = iroh::SecretKey::from_bytes(&[0x24; 32]);
        let binding = crate::p2p::lease::tests::wire::tests::fixture_binding()?;
        let ca = super::super::tests::fixture_ca_der()?;
        let mut assignment = json!({"schema":1,"device_public_key":URL_SAFE_NO_PAD.encode(key.public().as_bytes()),
            "task":42,"scope":WireBinding::from(&binding).scope});
        let mut issuer = json!({"schema":1,"origin":"https://fixture.invalid:9000","ca_sha256":hex::encode(Sha256::digest(&ca))});
        let write = |name: &str, bytes: &[u8]| -> Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(root.join(name))?;
            f.write_all(bytes)?;
            Ok(())
        };
        write("device.key", &[0x24; 32])?;
        write("authority-ca.der", &ca)?;
        write("issuer.json", issuer.to_string().as_bytes())?;
        write("assignment.json", assignment.to_string().as_bytes())?;
        let t = enrollment(&root)?;
        assert!(
            t.task == 42 && t.scope == binding.scope && t.origin == "https://fixture.invalid:9000"
        );
        assignment["device_public_key"] = json!(URL_SAFE_NO_PAD.encode([0x33; 32]));
        write("assignment.json", assignment.to_string().as_bytes())?;
        assert!(enrollment(&root).is_err());
        assignment["device_public_key"] = json!(URL_SAFE_NO_PAD.encode(key.public().as_bytes()));
        write("assignment.json", assignment.to_string().as_bytes())?;
        issuer["ca_sha256"] = json!("0".repeat(64));
        write("issuer.json", issuer.to_string().as_bytes())?;
        assert!(enrollment(&root).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unproved_private_paths_and_symlinks_refuse_without_opening_payload() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir_in(std::env::current_dir()?)?;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = temp.path().join("device.key");
        std::os::unix::fs::symlink("/dev/null", &path)?;
        assert!(private_file(temp.path(), "device.key").is_err());
        assert!(private_file(temp.path(), "missing").is_err());
        Ok(())
    }
}
