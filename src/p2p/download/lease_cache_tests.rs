// D12 controlled component proof: actual immutable source bytes/piece table,
// actual scoped source grant revocation on Unix, and the production receiver
// partial-file/hash/commit implementation across a natural lease boundary.
// No sockets, external provider, upstream, real model, or GPU are involved.
use super::*;
#[cfg(not(windows))]
use crate::p2p::Grant;
use crate::p2p::lease::{
    AssignmentScope, Binding, Issued, Provider, ProviderStatus, Resource, Session, StatusPublisher,
    VerifiedGrant, VerifiedStatus, status_channel,
};
use crate::p2p::{hash, stats::Stats};
use std::sync::atomic::AtomicUsize;

struct TestSource {
    payloads: Vec<Vec<u8>>,
    tables: Vec<Vec<u8>>,
    contents: Vec<Content>,
    address: iroh::EndpointAddr,
    #[cfg(not(windows))]
    network: Network,
}

impl TestSource {
    async fn new(root: PathBuf) -> Result<Self> {
        let address = iroh::EndpointAddr::new(iroh::SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:12345".parse()?);
        let mut payloads = Vec::new();
        let mut tables = Vec::new();
        let mut contents = Vec::new();
        #[cfg(not(windows))]
        let network = Network::new_engine(root.clone(), false, false)?;
        for index in 0..3u8 {
            let mut bytes = vec![10 + index; (2 * PIECE + 31) as usize];
            bytes[PIECE as usize..2 * PIECE as usize].fill(40 + index);
            bytes[2 * PIECE as usize..].fill(70 + index);
            let table = bytes
                .chunks(PIECE as usize)
                .flat_map(|b| Sha256::digest(b).to_vec())
                .collect::<Vec<_>>();
            let c = Content {
                digest: hash(&bytes),
                size: bytes.len() as u64,
                index: hash(&table),
                layout: PieceLayout::Legacy4MiB,
            };
            c.check_index(&table)?;
            #[cfg(not(windows))]
            {
                let base = &network.service.0;
                let blob = base.blob(&c)?;
                let table_path = base.index(&c)?;
                fs::create_dir_all(blob.parent().unwrap()).await?;
                fs::create_dir_all(table_path.parent().unwrap()).await?;
                fs::write(blob, &bytes).await?;
                fs::write(table_path, &table).await?;
            }
            payloads.push(bytes);
            tables.push(table);
            contents.push(c);
        }
        // Even the Windows branch is an isolated owner test directory.
        fs::create_dir_all(root).await?;
        Ok(Self {
            payloads,
            tables,
            contents,
            address,
            #[cfg(not(windows))]
            network,
        })
    }

    fn resources(&self) -> Vec<Resource> {
        self.contents
            .iter()
            .enumerate()
            .map(|(i, c)| Resource {
                digest: c.digest.clone(),
                bytes: c.size,
                legacy_only: i < 2,
                source_version: format!("fixture-resource-v1-{i}"),
            })
            .collect()
    }

    fn capability(generation: u64, index: usize) -> String {
        format!("{:064x}", generation * 10 + index as u64)
    }

    async fn issue(
        &self,
        binding: &Binding,
        resources: &[Resource],
        generation: u64,
        previous: Option<u64>,
    ) -> Result<VerifiedGrant> {
        ensure!(
            resources == self.resources(),
            "synthetic provider pin mismatch"
        );
        let mut links = Vec::new();
        #[cfg(not(windows))]
        let mut grants = BTreeMap::new();
        for (i, c) in self.contents.iter().enumerate() {
            let cap = Self::capability(generation, i);
            #[cfg(not(windows))]
            grants.insert(
                format!("fixture-{i}:latest"),
                Grant {
                    cap: cap.clone(),
                    content: c.clone(),
                    sent: Arc::default(),
                    automatic: true,
                },
            );
            links.push(
                Ticket {
                    addr: self.address.clone(),
                    cap,
                    content: c.clone(),
                }
                .encode()?,
            );
        }
        #[cfg(not(windows))]
        {
            // This is a new owner-verified synthetic generation, not a
            // renewal of an existing manual or persisted share.
            self.network
                .service
                .0
                .edit_with_persistence(
                    |cfg| {
                        cfg.shares = grants;
                        Ok(())
                    },
                    false,
                )
                .await?;
            if let Some(previous) = previous {
                for i in 0..self.contents.len() {
                    assert!(
                        self.network
                            .service
                            .serve(&Self::capability(previous, i), None)
                            .await
                            .is_err(),
                        "expired source capability still accepted"
                    );
                }
            }
        }
        let expires = std::time::Instant::now()
            + Duration::from_secs(if previous.is_none() { 5 } else { 60 });
        Ok(VerifiedGrant {
            binding: binding.clone(),
            generation,
            previous,
            expires,
            receive_only: true,
            resources: resources.to_vec(),
            links,
        })
    }

    async fn piece(
        &self,
        index: usize,
        generation: u64,
        ticket: &Ticket,
        piece: Option<u32>,
    ) -> Result<Vec<u8>> {
        ensure!(
            ticket.content == self.contents[index]
                && ticket.cap == Self::capability(generation, index),
            "wrong synthetic ticket"
        );
        #[cfg(not(windows))]
        {
            self.network.service.serve(&ticket.cap, piece).await
        }
        #[cfg(windows)]
        {
            match piece {
                None => Ok(self.tables[index].clone()),
                Some(i) => {
                    let (offset, bytes) = ticket.content.span(i)?;
                    Ok(self.payloads[index][offset as usize..offset as usize + bytes].to_vec())
                }
            }
        }
    }
}

struct TestProvider {
    source: Arc<TestSource>,
    status: Option<StatusPublisher>,
    refreshes: usize,
}

impl Provider for TestProvider {
    async fn initial(&mut self, binding: &Binding, resources: &[Resource]) -> Result<Issued> {
        let grant = self.source.issue(binding, resources, 1, None).await?;
        let (tx, notices) = status_channel(VerifiedStatus {
            binding: binding.clone(),
            generation: 1,
            status: ProviderStatus::Active,
        });
        self.status = Some(tx);
        Ok(Issued { grant, notices })
    }
    async fn refresh(
        &mut self,
        binding: &Binding,
        resources: &[Resource],
        previous: u64,
    ) -> Result<(VerifiedStatus, Issued)> {
        ensure!(previous == 1, "unexpected generation");
        self.refreshes += 1;
        let expired = VerifiedStatus {
            binding: binding.clone(),
            generation: previous,
            status: ProviderStatus::NaturallyExpired,
        };
        let grant = self
            .source
            .issue(binding, resources, 2, Some(previous))
            .await?;
        let (tx, notices) = status_channel(VerifiedStatus {
            binding: binding.clone(),
            generation: 2,
            status: ProviderStatus::Active,
        });
        self.status = Some(tx);
        Ok((expired, Issued { grant, notices }))
    }
}

#[tokio::test]
async fn three_resources_reuse_verified_cache_after_natural_lease_expiry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = Arc::new(TestSource::new(dir.path().join("seed")).await?);
    let receiver_root = dir.path().join("receiver");
    fs::create_dir_all(receiver_root.join("blobs")).await?;
    let store = Arc::new(Store::new_engine_cache(receiver_root.clone(), false, true)?);
    let mut provider = TestProvider {
        source: source.clone(),
        status: None,
        refreshes: 0,
    };
    let count = Arc::new(AtomicUsize::new(0));
    let count2 = count.clone();
    let source2 = source.clone();
    let store2 = store.clone();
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
        source.resources(),
    )?;
    let got = session
        .acquire(&mut provider, move |groups| {
            let generation = count2.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            let source = source2.clone();
            let store = store2.clone();
            async move {
                ensure!(groups.len() == 3, "incomplete synthetic resource set");
                let mut reused = 0;
                for (i, group) in groups.into_iter().enumerate() {
                    ensure!(group.len() == 1, "unexpected synthetic source count");
                    let ticket = Ticket::decode(&group[0])?;
                    let c = &ticket.content;
                    let path = store.path(&c.digest)?;
                    let _lock = store.transfer_lock(&c.digest)?;
                    let table = source.piece(i, generation, &ticket, None).await?;
                    c.check_index(&table)?;
                    assert_eq!(table, source.tables[i]);
                    let mut partial = Partial::open(path.clone(), c).await?;
                    let stats = Stats::default();
                    let mut progress =
                        stats.begin("synthetic-lease-fixture", &c.digest, c.size, None);
                    let (tx, _rx) = tokio::sync::mpsc::channel(32);
                    let needed = partial.resume(c, &table, &mut progress, &tx).await?;
                    if generation == 1 {
                        assert_eq!(needed, VecDeque::from([0, 1, 2]));
                        assert_eq!(progress.reused, 0);
                        for n in [0, 1] {
                            let data = source.piece(i, generation, &ticket, Some(n)).await?;
                            assert!(valid(&table, n, &data));
                            partial.write(n, &data).await?;
                        }
                        // Test-owned corruption after a successful write:
                        // the next lease must rehash instead of trusting the bit.
                        drop(partial);
                        let mut file = fs::OpenOptions::new()
                            .write(true)
                            .open(path.with_extension("swarm.part"))
                            .await?;
                        file.seek(SeekFrom::Start(PIECE)).await?;
                        file.write_all(&[0xff]).await?;
                        file.flush().await?;
                        drop(file);
                    } else {
                        assert_eq!(generation, 2);
                        assert_eq!(needed, VecDeque::from([1, 2]));
                        assert_eq!(progress.reused, PIECE);
                        reused += progress.reused;
                        for n in needed {
                            let data = source.piece(i, generation, &ticket, Some(n)).await?;
                            assert!(valid(&table, n, &data));
                            partial.write(n, &data).await?;
                        }
                        partial.commit(&store, c, false, false).await?;
                        assert_eq!(fs::read(path).await?, source.payloads[i]);
                    }
                }
                if generation == 1 {
                    // Exactly one natural expiry cancels this owned future,
                    // never dropping or deleting the verified cache.
                    std::future::pending::<Result<u64>>().await
                } else {
                    Ok(reused)
                }
            }
        })
        .await?;
    assert_eq!(got, 3 * PIECE);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(provider.refreshes, 1);
    assert!(!receiver_root.join("p2p/state.json").exists());
    assert!(!receiver_root.join("manifests").exists());
    Ok(())
}

// Test-only contract projection until the real authenticated resource
// authority / Checkpoint adapter is available. This reads the actual cache
// under the existing digest lock. It does not create a public API or
// substitute a raw P2P aggregate for next::inference::Checkpoint.
struct PrefixCheckpoint {
    source_version: String,
    verified_bytes: u64,
    prefix: String,
}

async fn verified_prefix(
    partial: &mut Partial,
    content: &Content,
    table: &[u8],
    trusted: &Resource,
    requested_version: &str,
) -> Result<PrefixCheckpoint> {
    ensure!(
        trusted.digest == content.digest
            && trusted.bytes == content.size
            && trusted.source_version == requested_version
            && (!trusted.legacy_only || content.layout.is_legacy()),
        "checkpoint object version or pin mismatch"
    );
    content.check_index(table)?;
    ensure!(
        partial.layout == content.layout,
        "checkpoint geometry mismatch"
    );
    let mut bits = vec![0; content.pieces()];
    partial.map.seek(SeekFrom::Start(0)).await?;
    partial.map.read_exact(&mut bits).await?;
    let mut hash = Sha256::new();
    let mut verified_bytes = 0u64;
    let mut buf = vec![0; content.layout.piece_bytes() as usize];
    for (i, marked) in bits.into_iter().enumerate() {
        if marked != 1 {
            break;
        }
        let (offset, len) = content.span(i as u32)?;
        partial.data.seek(SeekFrom::Start(offset)).await?;
        partial.data.read_exact(&mut buf[..len]).await?;
        if !valid(table, i as u32, &buf[..len]) {
            break;
        }
        hash.update(&buf[..len]);
        verified_bytes += len as u64;
    }
    Ok(PrefixCheckpoint {
        source_version: trusted.source_version.clone(),
        verified_bytes,
        prefix: format!("sha256:{:x}", hash.finalize()),
    })
}

#[tokio::test]
async fn next_checkpoint_prefix_is_not_sparse_verified_aggregate_or_a_new_version() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = TestSource::new(root.path().join("fixture-source")).await?;
    let receiver = root.path().join("fixture-receiver");
    fs::create_dir_all(receiver.join("blobs")).await?;
    let store = Store::new_engine_cache(receiver, false, true)?;
    let c = &source.contents[0];
    let table = &source.tables[0];
    let original = &source.payloads[0];
    let trusted = &source.resources()[0];
    let path = store.path(&c.digest)?;
    let _lock = store.transfer_lock(&c.digest)?;
    let mut partial = Partial::open(path.clone(), c).await?;
    partial.write(0, &original[..PIECE as usize]).await?;
    partial.write(2, &original[(2 * PIECE) as usize..]).await?;
    let before = fs::read(&partial.part).await?;
    let map_before = fs::read(&partial.map_path).await?;
    let p = verified_prefix(&mut partial, c, table, trusted, &trusted.source_version).await?;
    assert_eq!(p.source_version, trusted.source_version);
    assert_eq!(p.verified_bytes, PIECE);
    assert_eq!(p.prefix, hash(&original[..PIECE as usize]));
    assert!(
        verified_prefix(
            &mut partial,
            c,
            table,
            trusted,
            "changed-source-object-version"
        )
        .await
        .is_err()
    );
    let mut corrupt_table = table.clone();
    corrupt_table[0] ^= 1;
    assert!(
        verified_prefix(
            &mut partial,
            c,
            &corrupt_table,
            trusted,
            &trusted.source_version
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read(&partial.part).await?, before);
    assert_eq!(fs::read(&partial.map_path).await?, map_before);
    drop(partial);
    let mut reopened = Partial::open(path.clone(), c).await?;
    let stats = Stats::default();
    let mut progress = stats.begin("synthetic-checkpoint", &c.digest, c.size, None);
    let (tx, _rx) = tokio::sync::mpsc::channel(32);
    assert_eq!(
        reopened.resume(c, table, &mut progress, &tx).await?,
        VecDeque::from([1])
    );
    assert_eq!(progress.reused, PIECE + 31);
    let p = verified_prefix(&mut reopened, c, table, trusted, &trusted.source_version).await?;
    assert_eq!(p.verified_bytes, PIECE);
    // A stale positive map bit is not evidence: verify actual data again.
    reopened.data.seek(SeekFrom::Start(0)).await?;
    reopened.data.write_all(&[0xff]).await?;
    reopened.data.flush().await?;
    let p = verified_prefix(&mut reopened, c, table, trusted, &trusted.source_version).await?;
    assert_eq!(p.verified_bytes, 0);
    assert_eq!(p.prefix, hash(&[]));
    reopened.write(0, &original[..PIECE as usize]).await?;
    reopened
        .write(1, &original[PIECE as usize..(2 * PIECE) as usize])
        .await?;
    let p = verified_prefix(&mut reopened, c, table, trusted, &trusted.source_version).await?;
    assert_eq!(p.verified_bytes, c.size);
    assert_eq!(p.prefix, c.digest);
    assert!(!path.exists(), "projection cannot publish a resource");
    Ok(())
}
