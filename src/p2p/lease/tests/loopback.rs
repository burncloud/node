use crate::{
    diagnostics::DeploymentCode,
    p2p::{
        Network, PIECE, Ticket, hash,
        lease::{
            AssignmentScope, Binding, Issued, Provider, ProviderStatus, Resource, Session,
            StatusPublisher, VerifiedGrant, VerifiedStatus, status_channel,
        },
        stats::Limits,
    },
    store::Store,
    transport::{Node, SeedTransport},
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncSeekExt, AsyncWriteExt, SeekFrom},
    time::{Instant, sleep_until, timeout},
};

const MODEL: &str = "lease-network-fixture:latest";

fn model_fixture() -> Vec<u8> {
    fn text(dst: &mut Vec<u8>, s: &str) {
        dst.extend((s.len() as u64).to_le_bytes());
        dst.extend(s.as_bytes());
    }
    let mut v = Vec::new();
    v.extend(b"GGUF");
    v.extend(3u32.to_le_bytes());
    v.extend(1u64.to_le_bytes());
    v.extend(1u64.to_le_bytes());
    text(&mut v, "general.architecture");
    v.extend(8u32.to_le_bytes());
    text(&mut v, "llama");
    text(&mut v, "test.weight");
    v.extend(1u32.to_le_bytes());
    v.extend(PIECE.to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(0u64.to_le_bytes());
    v.resize(v.len().next_multiple_of(32), 0);
    for n in 1..=4 {
        v.resize(v.len() + PIECE as usize, n);
    }
    v
}

struct Fixture {
    seed: Network,
    archives: Store,
    models: Store,
    resources: Vec<Resource>,
    payloads: Vec<Vec<u8>>,
    first_task: Mutex<Option<String>>,
    reused_model: AtomicU64,
    transfers: AtomicUsize,
}

impl Fixture {
    async fn new(root: &std::path::Path) -> Result<Self> {
        let seed_root = root.join("seed");
        fs::create_dir_all(seed_root.join("blobs")).await?;
        let mut seed = Network::new_engine(seed_root.clone(), false, true)?;
        let s = Arc::get_mut(&mut seed.service.0).context("fixture seed already shared")?;
        s.receive_only = false;
        s.ephemeral_seed = Some(SeedTransport::PrivateIpv4(Ipv4Addr::LOCALHOST));
        s.up = Limits::new(8 * PIECE);
        let archives_root = root.join("archives");
        fs::create_dir_all(archives_root.join("blobs")).await?;
        let mut archives = Store::new_engine_cache(archives_root, false, true)?;
        Arc::get_mut(&mut archives.network.service.0)
            .context("fixture cache already shared")?
            .parallelism = 1;
        let models_root = root.join("models");
        fs::create_dir_all(models_root.join("blobs")).await?;
        fs::create_dir_all(models_root.join("manifests")).await?;
        let mut models = Store::new_engine_cache(models_root, false, true)?;
        let s = Arc::get_mut(&mut models.network.service.0)
            .context("fixture model receiver already shared")?;
        s.isolated_engine = false;
        s.parallelism = 1;
        let payloads = vec![vec![11; 131_073], vec![22; 262_145], model_fixture()];
        let resources = payloads
            .iter()
            .enumerate()
            .map(|(index, bytes)| Resource {
                digest: hash(bytes),
                bytes: bytes.len() as u64,
                legacy_only: index < 2,
                source_version: format!("loopback-fixture-version-{index}"),
            })
            .collect::<Vec<_>>();
        for (r, bytes) in resources.iter().zip(&payloads) {
            fs::write(
                seed_root
                    .join("blobs")
                    .join(format!("sha256-{}", crate::p2p::raw(&r.digest)?)),
                bytes,
            )
            .await?;
        }
        Ok(Self {
            seed,
            archives,
            models,
            resources,
            payloads,
            first_task: Mutex::new(None),
            reused_model: AtomicU64::new(0),
            transfers: AtomicUsize::new(0),
        })
    }

    fn revoke(&self) {
        self.seed.service.0.config.write().unwrap().shares.clear();
    }

    async fn old_capabilities_refused(&self, links: &[String]) -> Result<()> {
        let receiver = Node::bind_receive_only(iroh::RelayMode::Disabled).await?;
        for link in links {
            let ticket = Ticket::decode(link)?;
            let peer = receiver.connect(ticket.addr).await?;
            for piece in [None, Some(0)] {
                let error = peer.get(&ticket.cap, piece).await.unwrap_err();
                assert_eq!(
                    DeploymentCode::typed(&error),
                    Some(DeploymentCode::SourceRefused)
                );
            }
        }
        Ok(())
    }

    async fn inspect_partial_and_damage_one_piece(&self) -> Result<()> {
        let r = &self.resources[2];
        let path = self.models.path(&r.digest)?;
        assert!(!path.exists());
        assert!(self.models.list().await?.is_empty());
        let bits = fs::read(path.with_extension("swarm.map")).await?;
        let bytes = fs::read(path.with_extension("swarm.part")).await?;
        assert_eq!(bytes.len() as u64, r.bytes);
        let mut verified = 0;
        let mut damage = None;
        for (i, bit) in bits.into_iter().enumerate() {
            assert!(bit <= 1);
            if bit == 1 {
                let start = i * PIECE as usize;
                let end = (start + PIECE as usize).min(bytes.len());
                assert_eq!(
                    hash(&bytes[start..end]),
                    hash(&self.payloads[2][start..end])
                );
                verified += (end - start) as u64;
                if damage.is_none() {
                    damage = Some((start, (end - start) as u64));
                }
            }
        }
        assert!(verified >= 2 * PIECE && verified < r.bytes);
        let (offset, corrupted) = damage.context("expected one marked fixture piece")?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(path.with_extension("swarm.part"))
            .await?;
        f.seek(SeekFrom::Start(offset as u64)).await?;
        f.write_all(&[bytes[offset] ^ 0xff]).await?;
        f.sync_all().await?;
        drop(f.into_std().await);
        self.reused_model
            .store(verified - corrupted, Ordering::SeqCst);
        Ok(())
    }

    async fn archive(&self, i: usize, links: &[String], warm: bool) -> Result<()> {
        let r = &self.resources[i];
        let (tx, _rx) = tokio::sync::mpsc::channel(32);
        self.archives
            .network
            .fetch_engine_archive(
                &self.archives,
                &r.digest,
                r.bytes,
                "fixture-archive",
                &json!(links),
                &tx,
            )
            .await?;
        let last = self.archives.network.status()["last"].clone();
        assert_eq!(last["status"], "success");
        assert_eq!(last["completed"], r.bytes);
        assert_eq!(last["origin_bytes"], 0);
        assert_eq!(last["peer_bytes"], if warm { 0 } else { r.bytes });
        assert_eq!(last["reused_bytes"], if warm { r.bytes } else { 0 });
        assert_eq!(last["phases"]["verified_table_sources"], 1);
        let path = self.archives.path(&r.digest)?;
        let path = if cfg!(windows) {
            path.with_extension("swarm.part")
        } else {
            path
        };
        assert_eq!(hash(&fs::read(path).await?), r.digest);
        Ok(())
    }

    async fn transfer(
        &self,
        groups: Vec<Vec<String>>,
        revoke: Option<(Arc<StatusPublisher>, Binding)>,
    ) -> Result<()> {
        let generation = self.transfers.fetch_add(1, Ordering::SeqCst) + 1;
        assert_eq!(groups.len(), 3);
        self.archive(0, &groups[0], generation > 1).await?;
        self.archive(1, &groups[1], generation > 1).await?;
        let model = &self.resources[2];
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let links = json!(groups[2]);
        let run = self.models.network.fetch(
            &self.models,
            MODEL,
            &links,
            false,
            Some((&model.digest, model.bytes)),
            tx,
        );
        tokio::pin!(run);
        let mut receipt = None;
        loop {
            tokio::select! {
                biased;
                Some(progress) = rx.recv() => {
                    if generation == 1 && progress["peer_bytes"].as_u64().is_some_and(|n| n >= 2 * PIECE) {
                        assert_eq!(progress["origin_bytes"], 0);
                        let task = progress["local_resource_task_id"].as_str().context("missing local task")?;
                        *self.first_task.lock().unwrap() = Some(task.to_owned());
                        if let Some((publisher, binding)) = revoke {
                            self.revoke();
                            assert!(publisher.publish(&VerifiedStatus {
                                binding, generation: 1, status: ProviderStatus::Revoked,
                            }));
                        }
                        // The real downloader remains owned by this future.
                        // Stop polling it after an observed verified checkpoint;
                        // expiry/revocation must drop it before renewal.
                        return std::future::pending::<Result<()>>().await;
                    }
                    if progress["status"] == "success" {
                        receipt = Some(progress);
                    }
                }
                result = &mut run => {
                    result.expect("fixture model receiver failed");
                    break;
                }
            }
        }
        assert_eq!(generation, 2);
        while let Ok(progress) = rx.try_recv() {
            if progress["status"] == "success" {
                receipt = Some(progress);
            }
        }
        let receipt = receipt.expect("no terminal model receipt");
        assert_eq!(receipt["independent_pin_verified"], true);
        assert_eq!(receipt["auto_seed"], "not-authorized");
        let accounting = &receipt["transfer_accounting"];
        let reused = self.reused_model.load(Ordering::SeqCst);
        assert!(reused >= PIECE);
        assert_eq!(accounting["reused_bytes"], reused);
        assert_eq!(accounting["peer_bytes"], model.bytes - reused);
        assert_eq!(accounting["origin_bytes"], 0);
        assert_eq!(accounting["completed"], model.bytes);
        assert_eq!(accounting["digest"], model.digest);
        assert_eq!(
            accounting["local_resource_task_id"].as_str(),
            self.first_task.lock().unwrap().as_deref()
        );
        assert_eq!(
            hash(&fs::read(self.models.path(&model.digest)?).await?),
            model.digest
        );
        assert_eq!(self.models.get(MODEL).await?.digest, model.digest);
        println!(
            "{}",
            json!({
                "scope": "synthetic-pins-real-loopback-production-download-no-authority-claim",
                "generation": 2,
                "archives": self.resources[..2].iter().map(|r| json!({"sha256":r.digest,"bytes":r.bytes,"reused_bytes":r.bytes})).collect::<Vec<_>>(),
                "model": {"sha256": model.digest, "bytes":model.bytes,"reused_bytes":reused,"peer_bytes":model.bytes-reused,"origin_bytes":0,"stable_task":true,"damaged_marked_piece_refetched":true},
                "old_capabilities_refused_before_reissue":6,"old_capabilities_refused_after_reissue":6
            })
        );
        Ok(())
    }
}

type StatusSlot = Arc<Mutex<Option<(Arc<StatusPublisher>, Binding)>>>;

struct LoopbackProvider {
    fixture: Arc<Fixture>,
    publishers: Vec<Arc<StatusPublisher>>,
    slot: StatusSlot,
    links: Vec<String>,
    refreshes: usize,
    expiry: Option<tokio::task::JoinHandle<()>>,
}

impl LoopbackProvider {
    async fn issue(
        &mut self,
        binding: &Binding,
        resources: &[Resource],
        generation: u64,
    ) -> Result<Issued> {
        ensure!(
            resources == self.fixture.resources,
            "fixture resource mismatch"
        );
        let previous = if generation == 1 { None } else { Some(1) };
        let mut links = Vec::new();
        for r in resources {
            links.push(
                self.fixture
                    .seed
                    .share_ephemeral_blob(&r.digest, r.bytes)
                    .await?,
            );
        }
        self.links = links.clone();
        let (publisher, notices) = status_channel(VerifiedStatus {
            binding: binding.clone(),
            generation,
            status: ProviderStatus::Active,
        });
        let publisher = Arc::new(publisher);
        *self.slot.lock().unwrap() = Some((publisher.clone(), binding.clone()));
        self.publishers.push(publisher);
        let expires =
            std::time::Instant::now() + Duration::from_secs(if generation == 1 { 15 } else { 60 });
        let expiry_fixture = self.fixture.clone();
        let expiry_publisher = self.publishers.last().unwrap().clone();
        let expiry_binding = binding.clone();
        assert!(self.expiry.is_none());
        self.expiry = Some(tokio::spawn(async move {
            sleep_until(Instant::from_std(expires)).await;
            expiry_fixture.revoke();
            expiry_publisher.publish(&VerifiedStatus {
                binding: expiry_binding,
                generation,
                status: ProviderStatus::NaturallyExpired,
            });
        }));
        let grant = VerifiedGrant {
            binding: binding.clone(),
            generation,
            previous,
            expires,
            receive_only: true,
            resources: resources.to_vec(),
            links,
        };
        Ok(Issued { grant, notices })
    }
}

impl Drop for LoopbackProvider {
    fn drop(&mut self) {
        if let Some(expiry) = self.expiry.take() {
            expiry.abort();
        }
        self.fixture.revoke();
    }
}

impl Provider for LoopbackProvider {
    async fn initial(&mut self, binding: &Binding, resources: &[Resource]) -> Result<Issued> {
        self.issue(binding, resources, 1).await
    }

    async fn refresh(
        &mut self,
        binding: &Binding,
        resources: &[Resource],
        previous: u64,
    ) -> Result<(VerifiedStatus, Issued)> {
        assert_eq!(previous, 1);
        self.refreshes += 1;
        let expired = VerifiedStatus {
            binding: binding.clone(),
            generation: 1,
            status: ProviderStatus::NaturallyExpired,
        };
        self.expiry.take().context("missing source expiry")?.await?;
        self.fixture.old_capabilities_refused(&self.links).await?;
        self.fixture.inspect_partial_and_damage_one_piece().await?;
        let old = self.links.clone();
        let next = self.issue(binding, resources, 2).await?;
        self.fixture.old_capabilities_refused(&old).await?;
        Ok((expired, next))
    }
}

async fn scenario(revoke: bool) -> Result<()> {
    let root = tempfile::tempdir()?;
    let fixture = Arc::new(Fixture::new(root.path()).await?);
    let slot = StatusSlot::default();
    let mut provider = LoopbackProvider {
        fixture: fixture.clone(),
        publishers: vec![],
        slot: slot.clone(),
        links: vec![],
        refreshes: 0,
        expiry: None,
    };
    let session = Session::new(
        AssignmentScope {
            account: [1; 32],
            device: [2; 32],
            intent: [3; 32],
            workload: [4; 32],
            assignment_epoch: 5,
            deployment_generation: 6,
            artifact_manifest: [7; 32],
        },
        fixture.resources.clone(),
    )?;
    let run = session.acquire(&mut provider, |groups| {
        let fixture = fixture.clone();
        let revoke = if revoke {
            slot.lock().unwrap().clone()
        } else {
            None
        };
        async move { fixture.transfer(groups, revoke).await }
    });
    let result = timeout(Duration::from_secs(90), run).await?;
    if revoke {
        assert!(result.is_err());
        assert_eq!(provider.refreshes, 0);
        assert_eq!(fixture.transfers.load(Ordering::SeqCst), 1);
        assert!(fixture.first_task.lock().unwrap().is_some());
        assert!(fixture.models.list().await?.is_empty());
        assert!(!fixture.models.path(&fixture.resources[2].digest)?.exists());
        fixture.old_capabilities_refused(&provider.links).await?;
        println!(
            "{}",
            json!({
                "scope":"synthetic-pins-real-loopback-production-download-no-authority-claim",
                "generation":1,"refreshed":false,"manifest_published":false,"old_capabilities_refused":6
            })
        );
    } else {
        result?;
        assert_eq!(provider.refreshes, 1);
        assert_eq!(fixture.transfers.load(Ordering::SeqCst), 2);
        fixture.revoke();
        fixture.old_capabilities_refused(&provider.links).await?;
    }
    assert!(
        fixture.archives.network.status()["shares"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        fixture.models.network.status()["shares"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!root.path().join("archives/p2p/state.json").exists());
    assert!(!root.path().join("models/p2p/state.json").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actual_loopback_three_resources_renew_and_rehash_partial_model() -> Result<()> {
    scenario(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actual_loopback_three_resources_revocation_never_renews() -> Result<()> {
    scenario(true).await
}
