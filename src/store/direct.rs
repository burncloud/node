//! Standalone pinned GGUF downloads. The client for these requests never
//! inherits registry authorization, even if a user supplies a same-host URL.
mod range_probe;
use super::{Layer, MAX_BLOB, Model, Origin, Source, Store, digest_hex, normalize};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::{Client, Method, Response, StatusCode, Url, header};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use tokio::{fs, sync::mpsc::Sender};

fn loopback(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate(url: &Url) -> Result<()> {
    ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "GGUF URL cannot contain credentials or a fragment"
    );
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && loopback(url)),
        "GGUF download requires HTTPS or loopback HTTP"
    );
    Ok(())
}

fn parse(input: &str) -> Result<Url> {
    let url = Url::parse(input).map_err(|_| anyhow!("invalid GGUF URL"))?;
    validate(&url)?;
    Ok(url)
}

fn client(url: &Url) -> Result<Client> {
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(Duration::from_secs(20))
        .read_timeout(Duration::from_secs(120));
    if loopback(url) {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

pub(super) async fn request(
    client: &Client,
    input: &str,
    method: Method,
    offset: u64,
    end: Option<u64>,
) -> Result<Response> {
    let mut url = parse(input)?;
    let home = url.origin();
    for _ in 0..=5 {
        let mut req = client
            .request(method.clone(), url.clone())
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(last) = end {
            req = req.header(header::RANGE, format!("bytes={offset}-{last}"));
        } else if offset > 0 {
            req = req.header(header::RANGE, format!("bytes={offset}-"));
        }
        let response = req.send().await.map_err(reqwest::Error::without_url)?;
        if !response.status().is_redirection() {
            return response
                .error_for_status()
                .map_err(|e| e.without_url().into());
        }
        let target = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .context("invalid GGUF redirect")?;
        let next = url
            .join(target)
            .map_err(|_| anyhow!("invalid GGUF redirect"))?;
        validate(&next)?;
        ensure!(
            next.scheme() == "https" || (url.scheme() == "http" && next.origin() == home),
            "refusing an insecure GGUF redirect"
        );
        url = next;
    }
    bail!("too many GGUF redirects")
}

fn checked_size(size: u64) -> Result<u64> {
    ensure!(
        (24..=MAX_BLOB).contains(&size),
        "invalid GGUF size (expected 24 bytes to 1 TiB)"
    );
    Ok(size)
}

fn content_length(response: &Response) -> Option<u64> {
    response
        .headers()
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

async fn probe(c: &Client, url: &str) -> Result<u64> {
    // A presigned GET may explicitly disallow HEAD. Do not require a second
    // signature, or confuse a HEAD response's empty body with a zero-byte file.
    match request(c, url, Method::HEAD, 0, None).await {
        Ok(head)
            if head.status() == StatusCode::OK
                && !head.headers().contains_key(header::CONTENT_RANGE) =>
        {
            if let Some(size) = content_length(&head) {
                return checked_size(size);
            }
        }
        Err(err) if err.downcast_ref::<reqwest::Error>().is_none() => return Err(err),
        _ => {}
    }
    let r = request(c, url, Method::GET, 0, Some(0)).await?;
    let headers = r.headers();
    let size = match r.status() {
        StatusCode::OK if !headers.contains_key(header::CONTENT_RANGE) => content_length(&r),
        StatusCode::PARTIAL_CONTENT if content_length(&r).is_none_or(|n| n == 1) => {
            let mut ranges = headers.get_all(header::CONTENT_RANGE).iter();
            let value = ranges.next().and_then(|v| v.to_str().ok());
            ensure!(ranges.next().is_none(), "ambiguous GGUF probe range");
            value
                .and_then(|v| v.strip_prefix("bytes 0-0/"))
                .and_then(|v| v.parse().ok())
        }
        _ => None,
    };
    checked_size(size.context("server did not provide a valid GGUF length")?)
}

// Sanitize the whole error chain at the direct download boundary. Don't let
// transport-specific diagnostic context include a presigned request target.
fn public_error(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<reqwest::Error>() {
        Some(e) => match e.status() {
            Some(status) => anyhow!("GGUF download failed with HTTP {status}"),
            None if e.is_timeout() => anyhow!("GGUF download timed out"),
            None => anyhow!("GGUF download request failed"),
        },
        None => error,
    }
}

impl Store {
    /// Head-only model metadata qualification. No Store instance, files,
    /// model manifest, payload read, persistent source or grant is created.
    /// An advertised length is NOT evidence of the independent SHA-256.
    pub(crate) async fn probe_model_mirror_metadata(
        url: &str,
        expected_size: u64,
    ) -> Result<Value> {
        checked_size(expected_size)?;
        let url = parse(url)?;
        let c = client(&url).map_err(public_error)?;
        let started = std::time::Instant::now();
        // Unlike acquisition probing, this command never falls back to a GET.
        let response = request(&c, url.as_str(), Method::HEAD, 0, None)
            .await
            .map_err(public_error)?;
        let headers = response.headers();
        let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
        let advertised = lengths
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let checks = [
            ("http_200", response.status() == StatusCode::OK),
            (
                "single_content_length",
                advertised.is_some() && lengths.next().is_none(),
            ),
            ("pinned_length_matches", advertised == Some(expected_size)),
            (
                "no_content_range",
                !headers.contains_key(header::CONTENT_RANGE),
            ),
            (
                "identity_content_encoding",
                headers
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .all(|v| v.as_bytes().eq_ignore_ascii_case(b"identity")),
            ),
        ];
        let eligible = checks.iter().all(|(_, passed)| *passed);
        // Safe boolean facts only: never expose the value of an arbitrary
        // HTTP header (which might include opaque request data).
        let failed_checks: Vec<_> = checks
            .iter()
            .filter_map(|(name, passed)| (!passed).then_some(*name))
            .collect();
        Ok(
            json!({"metadata_eligible":eligible,"verified":false,"advertised_bytes":advertised,"http_status":response.status().as_u16(),"payload_bytes":0,"origin_bytes":0,"elapsed_ms":started.elapsed().as_millis(),"reason":if eligible {"length-matches"} else {"metadata-mismatch"},"failed_checks":failed_checks}),
        )
    }

    pub async fn pull_url(
        &self,
        name: &str,
        url: &str,
        digest: &str,
        tx: Sender<Value>,
    ) -> Result<()> {
        self.pull_url_internal(name, url, digest, None, tx).await
    }

    /// Explicit trusted mirror import: independent SHA-256 AND expected
    /// length. This is the only direct import eligible for auto-seeding.
    pub async fn pull_url_pinned_size(
        &self,
        name: &str,
        url: &str,
        digest: &str,
        expected_size: u64,
        tx: Sender<Value>,
    ) -> Result<()> {
        checked_size(expected_size)?;
        self.pull_url_internal(name, url, digest, Some(expected_size), tx)
            .await
    }

    async fn pull_url_internal(
        &self,
        name: &str,
        url: &str,
        digest: &str,
        expected_size: Option<u64>,
        tx: Sender<Value>,
    ) -> Result<()> {
        let name = normalize(name)?;
        let pin = digest.to_ascii_lowercase();
        let digest = format!("sha256:{}", pin.strip_prefix("sha256:").unwrap_or(&pin));
        digest_hex(&digest)?;
        self.require_ordinary_blob_association(&digest).await?;
        let url = parse(url)?;
        self.check_destination(&name, false).await?;
        let _lock = self.transfer_lock(&digest)?;
        let c = client(&url).map_err(public_error)?;
        tx.send(json!({"status":"checking GGUF source","digest":digest}))
            .await?;
        let size = tokio::select! {
            _ = tx.closed() => bail!("download cancelled"),
            result = probe(&c,url.as_str()) => result.map_err(public_error)?,
        };
        if let Some(expected) = expected_size {
            ensure!(
                size == expected,
                "GGUF mirror length differs from independent pin"
            );
        }
        let origin = Origin {
            source: Source::Direct(c),
            url: url.into(),
            size,
        };
        let layer = Layer {
            media_type: "application/octet-stream".into(),
            digest: digest.clone(),
            size,
        };
        let receipt = self
            .download(&origin, &layer, &tx)
            .await
            .map_err(public_error)?;
        let path = self.path(&digest)?;
        for ext in ["swarm.part", "swarm.map", "swarm.hashes"] {
            let _ = fs::remove_file(path.with_extension(ext)).await;
        }
        tx.send(json!({"status":"writing manifest"})).await?;
        self.put_checked(
            Model {
                name: name.clone(),
                license: crate::starter_notice::license(&digest, size)
                    .unwrap_or_default()
                    .into(),
                digest: digest.clone(),
                size,
                ..Model::default()
            },
            false,
        )
        .await?;
        let auto_seed = if expected_size.is_some() {
            self.network.auto_seed_verified(self, &name, &digest).await
        } else {
            "not-independently-sized"
        };
        tx.send(json!({
            "status":"success", "digest":digest, "bytes":size,
            "source":"direct-http", "origin_bytes":receipt.origin_bytes,
            "reused_bytes":receipt.reused_bytes, "peer_bytes":0,
            "independent_size_verified":expected_size.is_some(),
            "independent_pin_verified":true,
            "origin_accounting":"verified retained HTTP payload; excludes probes, discarded retries and framing",
            "auto_seed":auto_seed
        })).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
