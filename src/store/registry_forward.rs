//! A local ordinary registry authorization epoch, not registry credentials or
//! a deployment-group grant. Only actual body yields cross its short guard.
use super::{FIXED_ALIAS, Model, Store, fixed_group_pin, require_unsupported_share};
#[cfg(all(feature = "inference", any(windows, test)))]
use crate::external_engine::install::OrdinaryForwardEpoch;
use anyhow::{Context as _, Result, ensure};
use axum::body::Bytes;
use futures_util::{Stream, stream};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    task::Poll,
};
#[cfg(all(test, any(feature = "inference", unix)))]
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::Context,
};
#[cfg(all(test, any(feature = "inference", unix)))]
use tokio::sync::oneshot;

#[cfg(all(test, any(feature = "inference", unix)))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyPhase {
    Weight,
    Auxiliary,
    Manifest,
}
#[cfg(all(test, any(feature = "inference", unix)))]
pub(super) struct BodyFixture {
    phase: BodyPhase,
    after_first: bool,
    gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    pub(super) yielded: AtomicU64,
}
#[cfg(all(test, any(feature = "inference", unix)))]
impl BodyFixture {
    pub(super) fn new(
        phase: BodyPhase,
        after_first: bool,
    ) -> (Arc<Self>, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (tx, reached) = oneshot::channel();
        let (release, rx) = oneshot::channel();
        (
            Arc::new(Self {
                phase,
                after_first,
                gate: Mutex::new(Some((tx, rx))),
                yielded: AtomicU64::new(0),
            }),
            reached,
            release,
        )
    }
    fn take(self: &Arc<Self>, phase: BodyPhase) -> Option<BodyPause> {
        if phase != self.phase {
            return None;
        }
        let (reached, resume) = self.gate.lock().ok()?.take()?;
        Some(BodyPause {
            fixture: self.clone(),
            reached: Some(reached),
            resume,
            done: false,
        })
    }
}
#[cfg(all(test, any(feature = "inference", unix)))]
struct BodyPause {
    fixture: Arc<BodyFixture>,
    reached: Option<oneshot::Sender<()>>,
    resume: oneshot::Receiver<()>,
    done: bool,
}
#[cfg(all(test, any(feature = "inference", unix)))]
impl BodyPause {
    fn waiting(&mut self, cx: &mut Context<'_>) -> bool {
        if self.done
            || (self.fixture.after_first && self.fixture.yielded.load(Ordering::SeqCst) == 0)
        {
            return false;
        }
        if let Some(tx) = self.reached.take() {
            let _ = tx.send(());
        }
        if Pin::new(&mut self.resume).poll(cx).is_pending() {
            return true;
        }
        self.done = true;
        false
    }
    fn record(&self, bytes: &Poll<Option<io::Result<Bytes>>>) {
        if let Poll::Ready(Some(Ok(bytes))) = bytes {
            self.fixture
                .yielded
                .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        }
    }
}

// Retain the original identity handle throughout this epoch, without any
// owner lock. Unix cannot reuse its inode while the handle exists; on Windows
// the original read-attributes handle shares delete so owner retirement can
// proceed. Short poll handles never share delete and are never held over await.
struct FallbackRoot {
    admission: File,
    identity: (u64, u64),
}
#[cfg(unix)]
fn pin_root(path: &Path, _admission: bool) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    Ok(File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}
#[cfg(unix)]
fn root_identity(file: &File) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    ensure!(meta.is_dir(), "ordinary registry root is not a directory");
    Ok((meta.dev(), meta.ino()))
}
#[cfg(windows)]
fn pin_root(path: &Path, admission: bool) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    Ok(std::fs::OpenOptions::new()
        .access_mode(0x80) // FILE_READ_ATTRIBUTES
        .share_mode(if admission { 1 | 2 | 4 } else { 1 | 2 })
        .custom_flags(0x0020_0000 | 0x0200_0000) // OPEN_REPARSE_POINT | BACKUP_SEMANTICS
        .open(path)?)
}
#[cfg(windows)]
fn root_identity(file: &File) -> Result<(u64, u64)> {
    let info = winapi_util::file::information(file)?;
    ensure!(
        file.metadata()?.is_dir() && info.file_attributes() & 0x400 == 0,
        "ordinary registry root is not an ordinary directory"
    );
    Ok((info.volume_serial_number(), info.file_index()))
}
#[cfg(not(any(unix, windows)))]
fn pin_root(_path: &Path, _admission: bool) -> Result<File> {
    anyhow::bail!("ordinary registry root identity unsupported")
}
#[cfg(not(any(unix, windows)))]
fn root_identity(_file: &File) -> Result<(u64, u64)> {
    anyhow::bail!("ordinary registry root identity unsupported")
}

pub(super) struct RegistryForwardEpoch {
    root: PathBuf,
    fallback_identity: Option<FallbackRoot>,
    alias: String,
    digest: String,
    #[cfg(all(feature = "inference", any(windows, test)))]
    epoch: Option<OrdinaryForwardEpoch>,
    #[cfg(all(test, any(feature = "inference", unix)))]
    fixture: Option<Arc<BodyFixture>>,
}
impl RegistryForwardEpoch {
    pub(super) fn prepare(store: &Store, model: &Model) -> Result<Option<Arc<Self>>> {
        let pinned = fixed_group_pin(&model.digest);
        if model.name != FIXED_ALIAS && !pinned {
            return Ok(None);
        }
        require_unsupported_share(&store.root, &model.name, &model.digest)?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        let epoch = store
            .network
            .group_journal()
            .map(|journal| journal.ordinary_forward_epoch(pinned))
            .transpose()?;
        #[cfg(all(feature = "inference", any(windows, test)))]
        let fallback = epoch.is_none();
        #[cfg(not(all(feature = "inference", any(windows, test))))]
        let fallback = true;
        let fallback_identity = if fallback {
            let admission = pin_root(&store.root, true)?;
            let identity = root_identity(&admission)?;
            require_unsupported_share(&store.root, &model.name, &model.digest)?;
            let current = pin_root(&store.root, false)?;
            ensure!(
                identity == root_identity(&current)?,
                "ordinary registry root identity changed"
            );
            Some(FallbackRoot {
                admission,
                identity,
            })
        } else {
            None
        };
        Ok(Some(Arc::new(Self {
            root: store.root.clone(),
            fallback_identity,
            alias: model.name.clone(),
            digest: model.digest.clone(),
            #[cfg(all(feature = "inference", any(windows, test)))]
            epoch,
            #[cfg(all(test, any(feature = "inference", unix)))]
            fixture: store
                .registry
                .as_ref()
                .and_then(|registry| registry.forwarding_fixture.clone()),
        })))
    }
    fn authorize<T>(&self, action: impl FnOnce() -> T) -> Result<T> {
        #[cfg(all(feature = "inference", any(windows, test)))]
        if let Some(epoch) = &self.epoch {
            return epoch.authorize(action);
        }
        let bound = self
            .fallback_identity
            .as_ref()
            .context("ordinary registry root identity missing")?;
        let held = pin_root(&self.root, false)?;
        ensure!(
            root_identity(&bound.admission)? == bound.identity
                && root_identity(&held)? == bound.identity,
            "ordinary registry root identity changed"
        );
        require_unsupported_share(&self.root, &self.alias, &self.digest)?;
        let current = pin_root(&self.root, false)?;
        ensure!(
            root_identity(&current)? == bound.identity,
            "ordinary registry root identity changed"
        );
        // The short handles are released even when the body is Pending.
        // Unix fallback is not an owner-lock transaction.
        Ok(action())
    }
    pub(super) fn check(guard: Option<&Arc<Self>>) -> Result<()> {
        if let Some(guard) = guard {
            guard.authorize(|| ())?;
        }
        Ok(())
    }
    pub(super) fn streamed<S>(
        guard: Option<&Arc<Self>>,
        source: S,
        #[cfg(all(test, any(feature = "inference", unix)))] phase: BodyPhase,
    ) -> reqwest::Body
    where
        S: Stream<Item = io::Result<Bytes>> + Send + 'static,
    {
        let Some(guard) = guard.cloned() else {
            return reqwest::Body::wrap_stream(source);
        };
        let mut source = Box::pin(source);
        let mut refused = false;
        #[cfg(all(test, any(feature = "inference", unix)))]
        let mut pause = guard
            .fixture
            .as_ref()
            .and_then(|fixture| fixture.take(phase));
        // Do not guard the outer reqwest send future: that future may poll
        // its body in turn. Only the synchronous stream poll is authorized.
        reqwest::Body::wrap_stream(stream::poll_fn(move |cx| {
            if refused {
                return Poll::Ready(None);
            }
            #[cfg(all(test, any(feature = "inference", unix)))]
            if let Some(pause) = &mut pause
                && pause.waiting(cx)
            {
                return Poll::Pending;
            }
            match guard.authorize(|| {
                let yielded = source.as_mut().poll_next(cx);
                #[cfg(all(test, any(feature = "inference", unix)))]
                if let Some(pause) = &pause {
                    pause.record(&yielded);
                }
                yielded
            }) {
                Ok(poll) => poll.map(|item| item.map(|bytes| bytes.map_err(anyhow::Error::from))),
                Err(error) => {
                    refused = true;
                    Poll::Ready(Some(Err(error)))
                }
            }
        }))
    }
    pub(super) fn bytes(
        guard: Option<&Arc<Self>>,
        bytes: Vec<u8>,
        #[cfg(all(test, any(feature = "inference", unix)))] phase: BodyPhase,
    ) -> reqwest::Body {
        if guard.is_none() {
            return bytes.into();
        }
        Self::streamed(
            guard,
            stream::once(async move { Ok(Bytes::from(bytes)) }),
            #[cfg(all(test, any(feature = "inference", unix)))]
            phase,
        )
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_registry_admission_identity_allows_retirement_but_poll_pin_does_not() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?.join("models");
    let retired = root.with_file_name("retired");
    let next = root.with_file_name("next");
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("retained"), b"old ordinary data")?;
    let admission = pin_root(&root, true)?;
    let original = root_identity(&admission)?;
    std::fs::rename(&root, &retired)?;
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("ordinary"), b"new ordinary data")?;
    let poll = pin_root(&root, false)?;
    assert_ne!(root_identity(&poll)?, original);
    assert_eq!(root_identity(&admission)?, original);
    assert!(std::fs::rename(&root, &next).is_err());
    drop(poll);
    std::fs::rename(&root, &next)?;
    assert_eq!(
        std::fs::read(retired.join("retained"))?,
        b"old ordinary data"
    );
    assert_eq!(std::fs::read(next.join("ordinary"))?, b"new ordinary data");
    Ok(())
}
