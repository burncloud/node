//! Explicit bounded sampling of approved model mirrors. Never called by a
//! peer transfer; no Store, filesystem cache, manifest or grant is opened.
use super::{checked_size, client, parse, request};
use crate::store::Store;
use anyhow::{Result, ensure};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

const MIN_SAMPLE: u64 = 64 * 1024;
const MAX_SAMPLE: u64 = 4 * 1024 * 1024;
const SAMPLE_DEADLINE: Duration = Duration::from_secs(30);

fn validate_sample(expected: u64, sample: u64) -> Result<()> {
    checked_size(expected)?;
    ensure!(
        (MIN_SAMPLE..=MAX_SAMPLE).contains(&sample) && sample < expected,
        "require an explicit 64 KiB–4 MiB sample smaller than the pinned model"
    );
    Ok(())
}

struct Observation {
    started: Instant,
    sample: u64,
    received: u64,
    first_payload_ms: Option<u64>,
    http_status: Option<u16>,
}

impl Observation {
    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    fn report(&self, complete: bool, reason: &str, failed_checks: &[&str]) -> Value {
        let elapsed = self.elapsed_ms();
        json!({
            "sample_complete":complete,
            "verified":false,
            "requested_sample_bytes":self.sample,
            "payload_bytes":self.received,
            "origin_bytes":self.received,
            "peer_bytes":0,
            "first_payload_ms":self.first_payload_ms,
            "elapsed_ms":elapsed,
            "observed_goodput_bps":self.received.saturating_mul(1000)/elapsed.max(1),
            "http_status":self.http_status,
            "reason":reason,
            "failed_checks":failed_checks
        })
    }
}

impl Store {
    pub(crate) fn validate_model_mirror_range_sample(expected: u64, sample: u64) -> Result<()> {
        validate_sample(expected, sample)
    }

    pub(crate) async fn probe_model_mirror_range(
        url: &str,
        expected: u64,
        sample: u64,
    ) -> Result<Value> {
        probe_range(url, expected, sample, SAMPLE_DEADLINE).await
    }
}

async fn probe_range(url: &str, expected: u64, sample: u64, budget: Duration) -> Result<Value> {
    validate_sample(expected, sample)?;
    let url = parse(url)?;
    let c = client(&url)?;
    let mut obs = Observation {
        started: Instant::now(),
        sample,
        received: 0,
        first_payload_ms: None,
        http_status: None,
    };
    // One absolute deadline across redirects, response headers and body.
    // A timeout after partial progress must not erase observed origin bytes.
    let deadline = obs.started + budget;
    let mut response = match timeout_at(
        deadline,
        request(&c, url.as_str(), Method::GET, 0, Some(sample - 1)),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return Ok(obs.report(false, "request-refused-or-failed", &[])),
        Err(_) => return Ok(obs.report(false, "request-timeout", &[])),
    };
    obs.http_status = Some(response.status().as_u16());
    let headers = response.headers();
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let advertised = lengths
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let mut ranges = headers.get_all(header::CONTENT_RANGE).iter();
    let actual_range = ranges.next().and_then(|v| v.to_str().ok());
    let requested_range = format!("bytes 0-{}/{expected}", sample - 1);
    let checks = [
        ("http_206", response.status() == StatusCode::PARTIAL_CONTENT),
        (
            "exact_single_content_length",
            advertised == Some(sample) && lengths.next().is_none(),
        ),
        (
            "exact_single_content_range",
            actual_range == Some(requested_range.as_str()) && ranges.next().is_none(),
        ),
        (
            "identity_content_encoding",
            headers
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .all(|v| v.as_bytes().eq_ignore_ascii_case(b"identity")),
        ),
        (
            "no_transfer_encoding",
            !headers.contains_key(header::TRANSFER_ENCODING),
        ),
    ];
    let failed: Vec<_> = checks
        .iter()
        .filter_map(|(name, passed)| (!passed).then_some(*name))
        .collect();
    if !failed.is_empty() {
        // In particular, HTTP 200 ignoring Range is dropped before any app
        // body read. Never follow by downloading the entire model.
        return Ok(obs.report(false, "range-metadata-mismatch", &failed));
    }
    loop {
        match timeout_at(deadline, response.chunk()).await {
            Err(_) => return Ok(obs.report(false, "body-timeout", &[])),
            Ok(Err(_)) => return Ok(obs.report(false, "body-read-failed", &[])),
            Ok(Ok(None)) => {
                return Ok(if obs.received == sample {
                    obs.report(true, "sample-complete", &[])
                } else {
                    obs.report(false, "short-body", &[])
                });
            }
            Ok(Ok(Some(chunk))) => {
                if !chunk.is_empty() {
                    let elapsed = obs.elapsed_ms();
                    obs.first_payload_ms.get_or_insert(elapsed);
                    obs.received = obs.received.saturating_add(chunk.len() as u64);
                    if obs.received > sample {
                        return Ok(obs.report(false, "overlong-body", &[]));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::{Body, Bytes},
        http::{HeaderMap, Method as AxumMethod, StatusCode as AxumStatus, Uri, header},
        response::Response,
        routing::any,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    };

    async fn fixture(
        hits: Arc<AtomicUsize>,
        method: AxumMethod,
        uri: Uri,
        headers: HeaderMap,
    ) -> Response {
        hits.fetch_add(1, SeqCst);
        assert_eq!(method, AxumMethod::GET);
        assert_eq!(headers[header::RANGE], "bytes=0-65535");
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        assert!(!headers.contains_key(header::AUTHORIZATION));
        assert!(!headers.contains_key(header::REFERER));
        assert_eq!(uri.query(), Some("sig=synthetic-secret-canary"));
        let size = MIN_SAMPLE;
        let mut reply = Response::builder()
            .status(AxumStatus::PARTIAL_CONTENT)
            .header(header::CONTENT_LENGTH, size.to_string())
            .header(
                header::CONTENT_RANGE,
                format!("bytes 0-{}/{}", size - 1, size * 2),
            );
        match uri.path() {
            "/ignore" => reply = reply.status(AxumStatus::OK),
            "/wrong" => {
                reply = Response::builder()
                    .status(AxumStatus::PARTIAL_CONTENT)
                    .header(header::CONTENT_LENGTH, size.to_string())
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes 0-{}/{}", size - 1, size * 3),
                    );
            }
            "/encoded" => {
                reply = reply.header(header::CONTENT_ENCODING, "gzip");
            }
            "/stall" => {
                let stream = async_stream::stream! {
                    yield Ok::<Bytes, std::io::Error>(Bytes::from_static(b"partial bytes"));
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    yield Ok(Bytes::from(vec![0u8; MIN_SAMPLE as usize - 13]));
                };
                return reply.body(Body::from_stream(stream)).unwrap();
            }
            "/good" => {}
            _ => panic!("unexpected test path"),
        }
        reply.body(Body::from(vec![0u8; size as usize])).unwrap()
    }

    #[tokio::test]
    async fn mirror_range_sample_is_bounded_and_preserves_partial_accounting() -> Result<()> {
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let app = Router::new().route(
            "/{part}",
            any(move |m, u, h| fixture(count.clone(), m, u, h)),
        );
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", socket.local_addr()?);
        let task = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let url = |path: &str| format!("{base}/{path}?sig=synthetic-secret-canary");
        let size = MIN_SAMPLE * 2;
        let good = probe_range(&url("good"), size, MIN_SAMPLE, Duration::from_secs(3)).await?;
        assert_eq!(good["sample_complete"], true);
        assert_eq!(good["verified"], false);
        assert_eq!(good["payload_bytes"], MIN_SAMPLE);
        assert_eq!(good["origin_bytes"], MIN_SAMPLE);
        assert_eq!(good["peer_bytes"], 0);
        assert!(good["first_payload_ms"].is_number());
        assert!(!good.to_string().contains("synthetic-secret-canary"));
        for path in ["ignore", "wrong", "encoded"] {
            let r = probe_range(&url(path), size, MIN_SAMPLE, Duration::from_secs(3)).await?;
            assert_eq!(r["sample_complete"], false);
            assert_eq!(r["payload_bytes"], 0);
            assert_eq!(r["reason"], "range-metadata-mismatch");
            assert!(!r.to_string().contains("synthetic-secret-canary"));
        }
        let partial = probe_range(&url("stall"), size, MIN_SAMPLE, Duration::from_secs(1)).await?;
        assert_eq!(partial["sample_complete"], false);
        assert_eq!(partial["reason"], "body-timeout");
        assert_eq!(partial["payload_bytes"], 13);
        assert_eq!(partial["origin_bytes"], 13);
        assert!(partial["first_payload_ms"].is_number());
        assert_eq!(hits.load(SeqCst), 5);
        assert!(
            probe_range(&url("good"), size, size, Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            probe_range(&url("good"), size, 1, Duration::from_secs(1))
                .await
                .is_err()
        );
        assert_eq!(hits.load(SeqCst), 5, "invalid range must not use network");
        task.abort();
        Ok(())
    }
}
