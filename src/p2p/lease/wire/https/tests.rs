use super::*;
use crate::p2p::lease::Session;
use crate::p2p::lease::tests::wire::tests::{
    fixture, fixture_binding, fixture_links, proof, tables,
};
use std::sync::atomic::{AtomicUsize, Ordering};
#[path = "fixture.rs"]
mod fixture_server;
use fixture_server::Fixture;
#[cfg(feature = "inference")]
pub(super) fn fixture_ca_der() -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::STANDARD.decode(fixture_server::CA)?)
}

#[tokio::test]
async fn tls_session_renews_and_retries_one_live_activation_decision() -> Result<()> {
    let f = Fixture::start()?;
    let mut provider = f.provider()?;
    let counter = Arc::new(AtomicUsize::new(0));
    let count = counter.clone();
    let s = Session::new(f.scope.clone(), resources(&f.contract))?;
    let staged = s
        .acquire_prepared(&mut provider, move |links| {
            let attempt = count.fetch_add(1, Ordering::SeqCst);
            async move {
                ensure!(
                    links.len() == 3 && links.iter().all(|g| g.len() == 1),
                    "fixture resource group mismatch"
                );
                if attempt == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(42)
            }
        })
        .await?;
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(provider.live.as_ref().unwrap().continuity.generation, 2);
    assert!(provider.activation_plan(None, &proof(&f.contract)).is_err());
    let plan = provider.activation_plan(Some(PublishApproval), &proof(&f.contract))?;
    f.mode("drop_activation")?;
    assert!(provider.activate(&plan, None).await.is_err());
    f.mode("normal")?;
    let first = provider.activate(&plan, None).await?;
    let again = provider.activate(&plan, Some(&first)).await?;
    assert_eq!(first.activated_at_ms, again.activated_at_ms);
    assert!(again.end <= first.end && again.activation == first.activation);
    assert_eq!(f.decisions()?, 1);
    assert_eq!(staged.publish(Ok)?, 42);
    provider.revoke().await?;
    let events = f.events()?;
    assert_eq!(events.lines().filter(|s| *s == "authorize").count(), 1);
    assert_eq!(events.lines().filter(|s| *s == "renew").count(), 1);
    assert_eq!(events.lines().filter(|s| *s == "activate").count(), 3);
    assert!(events.lines().any(|s| s == "revoke"));
    Ok(())
}

#[tokio::test]
async fn trusted_tls_and_local_consent_fail_closed_before_transfer() -> Result<()> {
    let f = Fixture::start()?;
    assert!(HttpsProvider::new(f.trust(false)?, None).is_err());
    let mut bad = f.trust(false)?;
    bad.origin = "http://127.0.0.1".into();
    assert!(HttpsProvider::new(bad, Some(ReceiveApproval)).is_err());
    for other in [true, false] {
        let mut trust = f.trust(other)?;
        if !other {
            trust.origin = f.origin.replace("127.0.0.1", "localhost");
        }
        let mut invalid = HttpsProvider::new(trust, Some(ReceiveApproval))?;
        let s = Session::new(f.scope.clone(), resources(&f.contract))?;
        let calls = AtomicUsize::new(0);
        assert!(
            s.acquire(&mut invalid, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            })
            .await
            .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    assert!(f.events()?.is_empty());
    for mode in [
        "redirect",
        "status_error",
        "content_type",
        "oversize",
        "wrong_nonce",
    ] {
        f.mode(mode)?;
        let mut provider = f.provider()?;
        let s = Session::new(f.scope.clone(), resources(&f.contract))?;
        let calls = AtomicUsize::new(0);
        let result = s
            .acquire(&mut provider, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            })
            .await;
        assert!(result.is_err() && calls.load(Ordering::SeqCst) == 0);
    }
    assert!(!f.unexpected()?);
    assert_eq!(f.events()?.lines().filter(|s| *s == "authorize").count(), 5);
    Ok(())
}
#[tokio::test]
async fn late_active_status_does_not_extend_local_deadline() -> Result<()> {
    let f = Fixture::start()?;
    f.mode("late_active")?;
    let mut p = f.provider()?;
    let s = Session::new(f.scope.clone(), resources(&f.contract))?;
    let calls = AtomicUsize::new(0);
    let result = s
        .acquire(&mut p, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { std::future::pending::<Result<()>>().await }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!f.events()?.lines().any(|s| s == "renew"));
    Ok(())
}

#[tokio::test]
async fn queued_activation_cannot_send_after_monotonic_deadline() -> Result<()> {
    let f = Fixture::start()?;
    let mut p = f.provider()?;
    let _issued = p
        .initial(&fixture_binding()?, &resources(&f.contract))
        .await?;
    let plan = p.activation_plan(Some(PublishApproval), &proof(&f.contract))?;
    let live = p.current()?;
    let deadline = live.continuity.deadline;
    let lock = p.https.serial.lock().await;
    assert!(Instant::now() < deadline);
    let send = p.https.call(
        &live.contract,
        Action::Activate,
        1,
        Some("publish_verified"),
        Some((plan, deadline)),
    );
    let (result, ()) = tokio::join!(send, async {
        tokio::time::sleep_until((deadline + Duration::from_millis(30)).into()).await;
        drop(lock);
    });
    assert!(result.is_err() && Instant::now() >= deadline);
    assert!(!f.events()?.lines().any(|s| s == "activate") && f.decisions()? == 0);
    Ok(())
}
