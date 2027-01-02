use super::*;
use axum::{Router, extract::State, http::Request, response::IntoResponse};
use std::sync::{
    Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::sync::{Notify, mpsc};

struct Fixture {
    root: PathBuf,
    #[cfg(feature = "inference")]
    choices: PathBuf,
    digest: String,
    revoke_at_head: bool,
    revoked: AtomicBool,
    heads: AtomicU64,
    posts: AtomicU64,
    puts: AtomicU64,
    manifest: AtomicU64,
    payload: AtomicU64,
    weight_bytes: AtomicU64,
    manifest_bytes: AtomicU64,
    committed_manifests: AtomicU64,
    weight_prefix: StdMutex<Vec<u8>>,
    weight_progress: Notify,
    weight_finished: Notify,
}
impl Fixture {
    fn revoke(&self) -> Result<()> {
        #[cfg(feature = "inference")]
        crate::external_engine::install::group_fixture(&self.choices, &self.root, true)?;
        #[cfg(not(feature = "inference"))]
        std::fs::create_dir(self.root.join(".deployment-group-refusal"))?;
        self.revoked.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn observed(&self) -> (u64, u64, u64, u64, u64) {
        let read = |value: &AtomicU64| value.load(Ordering::SeqCst);
        (
            read(&self.heads),
            read(&self.posts),
            read(&self.puts),
            read(&self.manifest),
            read(&self.payload),
        )
    }
    async fn put(&self, req: Request<Body>) -> StatusCode {
        let manifest = req.uri().path().contains("/manifests/");
        let weight = req
            .uri()
            .query()
            .is_some_and(|q| q.ends_with(&self.digest[7..]));
        if manifest {
            self.manifest.fetch_add(1, Ordering::SeqCst);
        } else {
            self.puts.fetch_add(1, Ordering::SeqCst);
        }
        let mut stream = req.into_body().into_data_stream();
        let mut complete = true;
        let mut count = 0usize;
        while let Some(result) = stream.next().await {
            let Ok(bytes) = result else {
                complete = false;
                break;
            };
            count += bytes.len();
            assert!(count <= 1024 * 1024, "synthetic fixture body bounds");
            self.payload.fetch_add(bytes.len() as u64, Ordering::SeqCst);
            if manifest {
                self.manifest_bytes
                    .fetch_add(bytes.len() as u64, Ordering::SeqCst);
            }
            if weight {
                let mut prefix = self.weight_prefix.lock().unwrap();
                let n = (4096usize.saturating_sub(prefix.len())).min(bytes.len());
                prefix.extend_from_slice(&bytes[..n]);
                self.weight_bytes
                    .fetch_add(bytes.len() as u64, Ordering::SeqCst);
                self.weight_progress.notify_one();
            }
        }
        if weight {
            self.weight_finished.notify_one();
        }
        if !complete {
            return StatusCode::BAD_REQUEST;
        }
        if manifest {
            assert!(count > 0);
            self.committed_manifests.fetch_add(1, Ordering::SeqCst);
        }
        StatusCode::CREATED
    }
}
async fn registry(State(fixture): State<Arc<Fixture>>, req: Request<Body>) -> impl IntoResponse {
    match *req.method() {
        Method::HEAD => {
            fixture.heads.fetch_add(1, Ordering::SeqCst);
            if fixture.revoke_at_head
                && req.uri().path().ends_with(&fixture.digest)
                && !fixture.revoked.load(Ordering::SeqCst)
            {
                assert!(fixture.revoke().is_ok());
            }
            StatusCode::NOT_FOUND.into_response()
        }
        Method::POST => {
            fixture.posts.fetch_add(1, Ordering::SeqCst);
            (StatusCode::ACCEPTED, [(header::LOCATION, "upload-id")]).into_response()
        }
        Method::PUT => fixture.put(req).await.into_response(),
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
struct Pilot {
    _temp: tempfile::TempDir,
    store: Store,
    fixture: Arc<Fixture>,
    data: Vec<u8>,
    pin: String,
    old_manifest: Vec<u8>,
    server: tokio::task::JoinHandle<io::Result<()>>,
}
use std::io;
impl Pilot {
    async fn new(
        data: Vec<u8>,
        revoke_at_head: bool,
        gate: Option<Arc<BodyFixture>>,
    ) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let root = home.join("models");
        let mut store = Store::new(root.clone())?;
        #[cfg(feature = "inference")]
        let choices = home.join("engine-startup");
        #[cfg(feature = "inference")]
        {
            store.set_group_fixture(&choices)?;
            crate::external_engine::install::recovered_legacy_fixture(&choices)?;
        }
        let pin = digest(&data);
        store
            .import(FIXED_ALIAS, None, Body::from(data.clone()))
            .await?;
        store.copy(FIXED_ALIAS, "independent").await?;
        let old_manifest = fs::read(store.manifest(FIXED_ALIAS)).await?;
        let fixture = Arc::new(Fixture {
            root,
            #[cfg(feature = "inference")]
            choices,
            digest: pin.clone(),
            revoke_at_head,
            revoked: AtomicBool::new(false),
            heads: AtomicU64::new(0),
            posts: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            manifest: AtomicU64::new(0),
            payload: AtomicU64::new(0),
            weight_bytes: AtomicU64::new(0),
            manifest_bytes: AtomicU64::new(0),
            committed_manifests: AtomicU64::new(0),
            weight_prefix: StdMutex::new(Vec::new()),
            weight_progress: Notify::new(),
            weight_finished: Notify::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut target = Registry::new(Some(&format!("http://{}", listener.local_addr()?)), None)?;
        target.forwarding_fixture = gate;
        store.registry = Some(target);
        let router = Router::new().fallback(registry).with_state(fixture.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        Ok(Self {
            _temp: temp,
            store,
            fixture,
            data,
            pin,
            old_manifest,
            server,
        })
    }
    async fn unchanged(&self) -> Result<()> {
        assert_eq!(
            fs::read(self.store.manifest(FIXED_ALIAS)).await?,
            self.old_manifest
        );
        assert_eq!(fs::read(self.store.path(&self.pin)?).await?, self.data);
        Ok(())
    }
    async fn ordinary_success(&self, progress: mpsc::Sender<Value>) -> Result<()> {
        let before = self.fixture.observed();
        let committed = self.fixture.committed_manifests.load(Ordering::SeqCst);
        let weight = self.fixture.weight_bytes.load(Ordering::SeqCst);
        tokio::time::timeout(
            Duration::from_secs(10),
            self.store.push("independent", progress),
        )
        .await??;
        assert!(self.fixture.observed().4 > before.4);
        assert_eq!(self.fixture.observed().3, before.3 + 1);
        assert_eq!(
            self.fixture.committed_manifests.load(Ordering::SeqCst),
            committed + 1
        );
        assert_eq!(
            self.fixture.weight_bytes.load(Ordering::SeqCst),
            weight + self.data.len() as u64
        );
        self.unchanged().await
    }
}
impl Drop for Pilot {
    fn drop(&mut self) {
        self.server.abort();
    }
}
fn reported_success(reports: &mut mpsc::Receiver<Value>) -> bool {
    let mut success = false;
    while let Ok(value) = reports.try_recv() {
        success |= value["status"] == "success";
    }
    success
}
#[tokio::test]
async fn ordinary_registry_revoked_during_head_submits_no_payload() -> Result<()> {
    let pilot = Pilot::new(test_gguf(), true, None).await?;
    let (progress, mut reports) = mpsc::channel(16);
    let denied = tokio::time::timeout(
        Duration::from_secs(10),
        pilot.store.push(FIXED_ALIAS, progress.clone()),
    )
    .await?;
    assert!(pilot.fixture.revoked.load(Ordering::SeqCst));
    let before = pilot.fixture.observed();
    let success = reported_success(&mut reports);
    pilot.unchanged().await?;
    eprintln!(
        "actual revoked HEAD: head={} post={} put={} manifest={} body={} success={success}",
        before.0, before.1, before.2, before.3, before.4
    );
    assert!(denied.is_err() && !success);
    pilot.ordinary_success(progress).await?;
    assert_eq!(
        before,
        (1, 0, 0, 0, 0),
        "revoked owner must stop before upload request/body"
    );
    Ok(())
}
#[tokio::test]
async fn ordinary_registry_revoked_after_real_partial_weight_yield() -> Result<()> {
    let (gate, reached, release) = BodyFixture::new(BodyPhase::Weight, true);
    let mut data = test_gguf();
    data.resize(64 * 1024, 0xa5);
    let pilot = Pilot::new(data, false, Some(gate.clone())).await?;
    let (progress, mut reports) = mpsc::channel(16);
    let store = pilot.store.clone();
    let sender = progress.clone();
    let job = tokio::spawn(async move { store.push(FIXED_ALIAS, sender).await });
    tokio::time::timeout(Duration::from_secs(10), reached).await??;
    let yielded = gate.yielded.load(Ordering::SeqCst);
    assert!(yielded > 0 && yielded < pilot.data.len() as u64);
    tokio::time::timeout(Duration::from_secs(10), async {
        while pilot.fixture.weight_bytes.load(Ordering::SeqCst) < yielded {
            pilot.fixture.weight_progress.notified().await;
        }
    })
    .await?;
    assert_eq!(pilot.fixture.weight_bytes.load(Ordering::SeqCst), yielded);
    let prefix = pilot.fixture.weight_prefix.lock().unwrap().clone();
    assert!(!prefix.is_empty());
    assert_eq!(prefix, pilot.data[..prefix.len()]);
    pilot.fixture.revoke()?;
    release
        .send(())
        .map_err(|()| anyhow::anyhow!("partial body released too early"))?;
    let denied = tokio::time::timeout(Duration::from_secs(10), job).await??;
    assert!(denied.is_err() && !reported_success(&mut reports));
    tokio::time::timeout(
        Duration::from_secs(10),
        pilot.fixture.weight_finished.notified(),
    )
    .await?;
    assert_eq!(gate.yielded.load(Ordering::SeqCst), yielded);
    assert_eq!(pilot.fixture.weight_bytes.load(Ordering::SeqCst), yielded);
    assert_eq!(pilot.fixture.manifest_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.committed_manifests.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.observed().3, 0);
    pilot.unchanged().await?;
    pilot.ordinary_success(progress).await?;
    eprintln!(
        "actual partial HTTP weight: yielded={yielded} received={yielded} remaining={} manifest=0",
        pilot.data.len() as u64 - yielded
    );
    Ok(())
}
#[tokio::test]
async fn ordinary_registry_revoked_before_real_manifest_body_yield() -> Result<()> {
    let (gate, reached, release) = BodyFixture::new(BodyPhase::Manifest, false);
    let pilot = Pilot::new(test_gguf(), false, Some(gate.clone())).await?;
    let (progress, mut reports) = mpsc::channel(16);
    let store = pilot.store.clone();
    let sender = progress.clone();
    let job = tokio::spawn(async move { store.push(FIXED_ALIAS, sender).await });
    tokio::time::timeout(Duration::from_secs(10), reached).await??;
    assert_eq!(
        pilot.fixture.weight_bytes.load(Ordering::SeqCst),
        pilot.data.len() as u64
    );
    assert!(
        pilot.fixture.observed().2 >= 2,
        "weight plus configuration must be uploaded"
    );
    assert_eq!(gate.yielded.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.manifest_bytes.load(Ordering::SeqCst), 0);
    pilot.fixture.revoke()?;
    release
        .send(())
        .map_err(|()| anyhow::anyhow!("manifest body released too early"))?;
    let denied = tokio::time::timeout(Duration::from_secs(10), job).await??;
    assert!(denied.is_err() && !reported_success(&mut reports));
    assert_eq!(gate.yielded.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.manifest_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.committed_manifests.load(Ordering::SeqCst), 0);
    pilot.unchanged().await?;
    let before = pilot.fixture.observed();
    tokio::time::timeout(
        Duration::from_secs(10),
        pilot.store.push("independent", progress),
    )
    .await??;
    assert_eq!(pilot.fixture.committed_manifests.load(Ordering::SeqCst), 1);
    assert_eq!(
        pilot.fixture.weight_bytes.load(Ordering::SeqCst),
        2 * pilot.data.len() as u64
    );
    pilot.unchanged().await?;
    eprintln!(
        "actual manifest frontier: old requests={} complete blobs={} old manifest bytes=0, independent committed=1",
        before.3, before.2
    );
    Ok(())
}

#[tokio::test]
async fn ordinary_registry_valid_fixed_alias_completes_real_body_and_manifest() -> Result<()> {
    let mut data = test_gguf();
    data.resize(64 * 1024, 0x42);
    let pilot = Pilot::new(data, false, None).await?;
    let (progress, mut reports) = mpsc::channel(16);
    tokio::time::timeout(
        Duration::from_secs(10),
        pilot.store.push(FIXED_ALIAS, progress),
    )
    .await??;
    assert!(reported_success(&mut reports));
    assert!(!pilot.fixture.revoked.load(Ordering::SeqCst));
    assert_eq!(
        pilot.fixture.weight_bytes.load(Ordering::SeqCst),
        pilot.data.len() as u64
    );
    assert_eq!(pilot.fixture.committed_manifests.load(Ordering::SeqCst), 1);
    assert!(pilot.fixture.manifest_bytes.load(Ordering::SeqCst) > 0);
    let prefix = pilot.fixture.weight_prefix.lock().unwrap().clone();
    assert_eq!(prefix, pilot.data[..4096]);
    pilot.unchanged().await?;
    eprintln!(
        "actual authorized fixed alias complete weight={} committed_manifest=1",
        pilot.data.len()
    );
    Ok(())
}

#[tokio::test]
async fn ordinary_registry_revoked_before_real_metadata_body_yield() -> Result<()> {
    let (gate, reached, release) = BodyFixture::new(BodyPhase::Auxiliary, false);
    let pilot = Pilot::new(test_gguf(), false, Some(gate.clone())).await?;
    let (progress, mut reports) = mpsc::channel(16);
    let store = pilot.store.clone();
    let sender = progress.clone();
    let job = tokio::spawn(async move { store.push(FIXED_ALIAS, sender).await });
    tokio::time::timeout(Duration::from_secs(10), reached).await??;
    let admitted = pilot.data.len() as u64;
    assert_eq!(pilot.fixture.weight_bytes.load(Ordering::SeqCst), admitted);
    assert_eq!(pilot.fixture.observed().4, admitted);
    assert_eq!(gate.yielded.load(Ordering::SeqCst), 0);
    pilot.fixture.revoke()?;
    release
        .send(())
        .map_err(|()| anyhow::anyhow!("metadata body released too early"))?;
    let denied = tokio::time::timeout(Duration::from_secs(10), job).await??;
    assert!(denied.is_err() && !reported_success(&mut reports));
    assert_eq!(gate.yielded.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.observed().4, admitted);
    assert_eq!(pilot.fixture.manifest_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(pilot.fixture.committed_manifests.load(Ordering::SeqCst), 0);
    pilot.unchanged().await?;
    pilot.ordinary_success(progress).await?;
    eprintln!(
        "actual metadata frontier: accepted weight={admitted}, metadata yield=0, old manifest=0"
    );
    Ok(())
}

#[tokio::test]
async fn registry_raw_fixed_pin_epoch_is_bound_even_under_another_alias() -> Result<()> {
    let pilot = Pilot::new(test_gguf(), false, None).await?;
    // Authorization metadata only: there is deliberately no file for the
    // official pinned 4B digest and no assertion of official weight transfer.
    let pin = crate::hardware::profile("qwen3-4b").context("fixed profile")?;
    let model = Model {
        name: "ordinary-pin:latest".into(),
        digest: format!("sha256:{}", pin.sha256),
        ..Model::default()
    };
    assert!(!pilot.store.path(&model.digest)?.exists());
    let epoch =
        RegistryForwardEpoch::prepare(&pilot.store, &model)?.context("raw pin must be guarded")?;
    RegistryForwardEpoch::check(Some(&epoch))?;
    pilot.fixture.revoke()?;
    assert!(RegistryForwardEpoch::check(Some(&epoch)).is_err());
    assert!(RegistryForwardEpoch::prepare(&pilot.store, &model).is_err());
    let ordinary = pilot.store.get_ordinary("independent").await?;
    assert!(RegistryForwardEpoch::prepare(&pilot.store, &ordinary)?.is_none());
    assert!(!pilot.store.path(&model.digest)?.exists());
    assert_eq!(pilot.fixture.observed(), (0, 0, 0, 0, 0));
    pilot.unchanged().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn registry_replaced_root_refuses_remaining_actual_body() -> Result<()> {
    let (gate, reached, release) = BodyFixture::new(BodyPhase::Weight, true);
    let mut data = test_gguf();
    data.resize(64 * 1024, 0x42);
    let pilot = Pilot::new(data, false, Some(gate.clone())).await?;
    let (progress, mut reports) = mpsc::channel(16);
    let store = pilot.store.clone();
    let sender = progress.clone();
    let job = tokio::spawn(async move { store.push(FIXED_ALIAS, sender).await });
    tokio::time::timeout(Duration::from_secs(10), reached).await??;
    let admitted = gate.yielded.load(Ordering::SeqCst);
    assert!(admitted > 0 && admitted < pilot.data.len() as u64);
    tokio::time::timeout(Duration::from_secs(10), async {
        while pilot.fixture.weight_bytes.load(Ordering::SeqCst) < admitted {
            pilot.fixture.weight_progress.notified().await;
        }
    })
    .await?;
    assert_eq!(pilot.fixture.weight_bytes.load(Ordering::SeqCst), admitted);
    let old = pilot.fixture.root.with_file_name("moved-models");
    let manifest = pilot.store.manifest(FIXED_ALIAS);
    let blob = pilot.store.path(&pilot.pin)?;
    let moved_manifest = old
        .join("manifests")
        .join(manifest.file_name().context("manifest leaf")?);
    let moved_blob = old
        .join("blobs")
        .join(blob.file_name().context("blob leaf")?);
    fs::rename(&pilot.fixture.root, &old).await?;
    fs::create_dir(&pilot.fixture.root).await?;
    assert!(!manifest.exists() && !blob.exists());
    release
        .send(())
        .map_err(|()| anyhow::anyhow!("root body released too early"))?;
    let denied = tokio::time::timeout(Duration::from_secs(10), job).await??;
    let success = reported_success(&mut reports);
    tokio::time::timeout(
        Duration::from_secs(10),
        pilot.fixture.weight_finished.notified(),
    )
    .await?;
    let yielded = gate.yielded.load(Ordering::SeqCst);
    let received = pilot.fixture.weight_bytes.load(Ordering::SeqCst);
    let committed = pilot.fixture.committed_manifests.load(Ordering::SeqCst);
    assert_eq!(fs::read(&moved_manifest).await?, pilot.old_manifest);
    assert_eq!(fs::read(&moved_blob).await?, pilot.data);
    let mut fresh = Store::new(pilot.fixture.root.clone())?;
    fresh.registry = pilot.store.registry.clone();
    let unrelated = test_gguf();
    let fresh_pin = digest(&unrelated);
    fresh
        .import("fresh-ordinary", None, Body::from(unrelated.clone()))
        .await?;
    tokio::time::timeout(
        Duration::from_secs(10),
        fresh.push("fresh-ordinary", progress),
    )
    .await??;
    assert!(reported_success(&mut reports));
    assert_eq!(
        pilot.fixture.committed_manifests.load(Ordering::SeqCst),
        committed + 1
    );
    assert_eq!(fs::read(fresh.path(&fresh_pin)?).await?, unrelated);
    assert_eq!(fs::read(&moved_manifest).await?, pilot.old_manifest);
    assert_eq!(fs::read(&moved_blob).await?, pilot.data);
    eprintln!(
        "actual root replacement: admitted={admitted} yielded={yielded} received={received} committed={committed} success={success}"
    );
    assert!(denied.is_err() && !success);
    assert_eq!(yielded, admitted);
    assert_eq!(received, admitted);
    assert_eq!(committed, 0);
    Ok(())
}
