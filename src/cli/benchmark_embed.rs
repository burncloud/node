//! Explicit local synthetic embedding throughput, not a quality or GPU audit.
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use reqwest::{Client, RequestBuilder, StatusCode, Url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const CORPUS: &str = "burncloud-synthetic-embed-v1";
const MAX_BODY: usize = 8 * 1024 * 1024;
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Compute {
    Cpu,
    Gpu,
}

#[derive(Args)]
#[command(
    after_help = "No model download or upload. Uses unique synthetic English documents, one unmeasured warm-up, and serial batches. Run on an idle local daemon. GPU is a requested backend, not measured placement; the result is not a quality, cost or WAN benchmark."
)]
pub(super) struct BenchmarkEmbed {
    /// An already installed embedding model
    model: String,
    /// Required independently known complete model weight SHA-256
    #[arg(long)]
    sha256: String,
    /// Exact expected embedding dimensions
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=4096))]
    dimensions: u16,
    /// Number of measured batches
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=256))]
    batches: u16,
    /// Documents per batch
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=16))]
    batch_size: u16,
    /// Explicit CPU or GPU request
    #[arg(long, value_enum, default_value = "cpu")]
    compute: Compute,
    /// Explicit CPU threads for comparable runs
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    threads: u16,
    /// Measured workload deadline in seconds (excludes verification and warm-up)
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u16).range(1..=1200))]
    max_seconds: u16,
}

fn document(index: usize) -> String {
    let subjects = [
        "inventory",
        "support",
        "warehouse",
        "invoice",
        "shipping",
        "meeting",
    ];
    let actions = [
        "reviewed",
        "updated",
        "checked",
        "filed",
        "scheduled",
        "confirmed",
    ];
    let topics = [
        "delivery condition",
        "service interval",
        "document accuracy",
        "quality review",
        "resource planning",
        "customer request",
    ];
    format!(
        "Synthetic record {index:06}: The {} team {} the {}. A routine review recorded the status, expected next step, and a reference to the internal checklist. This example contains no external customer information.",
        subjects[index % subjects.len()],
        actions[(index / subjects.len()) % actions.len()],
        topics[(index / (subjects.len() * actions.len())) % topics.len()],
    )
}

fn corpus_hash(count: usize) -> String {
    let mut h = Sha256::new();
    for index in 0..count {
        let text = document(index);
        h.update((text.len() as u64).to_be_bytes());
        h.update(text.as_bytes());
    }
    format!("sha256:{:x}", h.finalize())
}

async fn bounded(request: RequestBuilder, timeout: Duration) -> Result<Value> {
    let mut response = request
        .timeout(timeout)
        .send()
        .await
        .context("local benchmark request failed")?;
    ensure!(
        response.status() == StatusCode::OK,
        "local benchmark HTTP request refused"
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_BODY as u64),
        "local benchmark response too large"
    );
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("local benchmark response interrupted")?
    {
        ensure!(
            data.len()
                .checked_add(chunk.len())
                .is_some_and(|n| n <= MAX_BODY),
            "local benchmark response too large"
        );
        data.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&data).context("invalid local benchmark response")?;
    ensure!(
        value.is_object() && value.get("error").is_none(),
        "local benchmark response rejected"
    );
    Ok(value)
}

fn endpoint(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_path(path);
    url
}

#[derive(Clone, Copy)]
struct Counts {
    accepted: u64,
    completed: u64,
    failed: u64,
    canceled: u64,
}

fn counts(value: &Value) -> Result<Counts> {
    let s = &value["state"];
    ensure!(
        s["accepting_new_work"] == true
            && s["active"].as_u64() == Some(0)
            && s["queued"].as_u64() == Some(0),
        "benchmark requires an idle, accepting local daemon"
    );
    let metric = |key: &str| {
        s[key]
            .as_u64()
            .context("missing benchmark admission counter")
    };
    Ok(Counts {
        accepted: metric("accepted")?,
        completed: metric("completed")?,
        failed: metric("failed")?,
        canceled: metric("canceled_before_start")?,
    })
}

fn check_delta(before: Counts, after: Counts, requests: u64) -> Result<()> {
    ensure!(
        after.accepted.checked_sub(before.accepted) == Some(requests)
            && after.completed.checked_sub(before.completed) == Some(requests)
            && after.failed == before.failed
            && after.canceled == before.canceled,
        "concurrent work or counter discontinuity invalidated benchmark"
    );
    Ok(())
}

fn embedding_tokens(value: &Value, model: &str, rows: usize, dimensions: usize) -> Result<u64> {
    ensure!(value["model"] == model, "benchmark response model mismatch");
    let vectors = value["embeddings"]
        .as_array()
        .context("missing benchmark embeddings")?;
    ensure!(
        vectors.len() == rows,
        "benchmark response document count mismatch"
    );
    for vector in vectors {
        let values = vector.as_array().context("invalid embedding")?;
        ensure!(
            values.len() == dimensions
                && values
                    .iter()
                    .all(|v| v.as_f64().is_some_and(f64::is_finite)),
            "benchmark embedding dimension/value mismatch"
        );
    }
    value["prompt_eval_count"]
        .as_u64()
        .filter(|n| *n > 0)
        .context("missing positive benchmark token count")
}

fn p95(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[(samples.len() * 95).div_ceil(100) - 1]
}

impl BenchmarkEmbed {
    async fn request(
        &self,
        client: &Client,
        base: &Url,
        model: &str,
        digest: &str,
        input: &[String],
        timeout: Duration,
    ) -> Result<u64> {
        let num_gpu = match self.compute {
            Compute::Cpu => 0,
            Compute::Gpu => 10000,
        };
        let response = bounded(client.post(endpoint(base, "/api/embed")).json(&json!({
            "model":model,"expected_digest":digest,"input":input,"truncate":false,
            "keep_alive":"2m","options":{"num_gpu":num_gpu,"num_ctx":512,"num_batch":512,"num_thread":self.threads}
        })), timeout).await?;
        embedding_tokens(&response, model, input.len(), usize::from(self.dimensions))
    }

    async fn measure(&self, raw: &str) -> Result<Value> {
        let base = crate::diagnostics::loopback_url(raw)
            .context("benchmark requires a plain HTTP loopback BURNCLOUD_HOST")?;
        let model = crate::store::normalize(&self.model)?;
        let digest = format!(
            "sha256:{}",
            self.sha256
                .strip_prefix("sha256:")
                .unwrap_or(&self.sha256)
                .to_ascii_lowercase()
        );
        ensure!(
            super::is_digest(&digest),
            "benchmark requires a complete hexadecimal SHA-256"
        );
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        let runtime = bounded(
            client.get(endpoint(&base, "/api/runtime")),
            Duration::from_secs(10),
        )
        .await?;
        ensure!(
            runtime["runtime"] == "burncloud-node"
                && runtime["version"] == VERSION
                && runtime["inference"] == true,
            "benchmark requires the matching BurnCloud Node inference daemon"
        );
        let gpu = runtime["gpu_offload_supported"]
            .as_bool()
            .context("invalid daemon GPU capability")?;
        ensure!(
            !matches!(self.compute, Compute::Gpu) || gpu,
            "daemon does not support requested GPU offload"
        );
        let before = counts(
            &bounded(
                client.get(endpoint(&base, "/api/admission")),
                Duration::from_secs(10),
            )
            .await?,
        )?;
        let check_start = Instant::now();
        let verified = bounded(
            client
                .post(endpoint(&base, "/api/verify"))
                .json(&json!({"model":model})),
            Duration::from_secs(120),
        )
        .await?;
        ensure!(
            verified["verified"] == true
                && verified["model"] == model
                && verified["digest"] == digest,
            "benchmark model is missing or does not match the pinned digest"
        );
        let verified_bytes = verified["size"]
            .as_u64()
            .filter(|n| *n > 0)
            .context("missing verified model size")?;
        let verify_ms = check_start.elapsed().as_secs_f64() * 1000.0;

        let documents = usize::from(self.batches) * usize::from(self.batch_size);
        let warm_start = Instant::now();
        self.request(
            &client,
            &base,
            &model,
            &digest,
            &[document(documents)],
            Duration::from_secs(90),
        )
        .await?;
        let warmup_ms = warm_start.elapsed().as_secs_f64() * 1000.0;
        let text_hash = corpus_hash(documents);
        let mut samples = Vec::with_capacity(usize::from(self.batches));
        let mut tokens = 0u64;
        let limit = Duration::from_secs(u64::from(self.max_seconds));
        let start = Instant::now();
        for batch in 0..usize::from(self.batches) {
            let input: Vec<_> = (batch * usize::from(self.batch_size)
                ..(batch + 1) * usize::from(self.batch_size))
                .map(document)
                .collect();
            let remaining = limit
                .checked_sub(start.elapsed())
                .context("benchmark deadline exceeded")?;
            let batch_start = Instant::now();
            let count = self
                .request(&client, &base, &model, &digest, &input, remaining)
                .await?;
            tokens = tokens
                .checked_add(count)
                .context("benchmark token counter overflow")?;
            samples.push(batch_start.elapsed().as_secs_f64() * 1000.0);
        }
        let elapsed = start.elapsed();
        ensure!(
            elapsed <= limit && !elapsed.is_zero(),
            "benchmark deadline exceeded"
        );
        let after = counts(
            &bounded(
                client.get(endpoint(&base, "/api/admission")),
                Duration::from_secs(10),
            )
            .await?,
        )?;
        check_delta(before, after, u64::from(self.batches) + 1)?;
        let seconds = elapsed.as_secs_f64();
        Ok(json!({
            "schema":1,"product":"BurnCloud Node","version":VERSION,"result":"pass",
            "scope":"synthetic unique English documents; local serial batches; no quality, cost, WAN or measured GPU claim",
            "corpus":CORPUS,"corpus_sha256":text_hash,"weight_sha256":digest,"weight_bytes":verified_bytes,
            "compute_requested":match self.compute {Compute::Cpu=>"cpu",Compute::Gpu=>"gpu"},
            "gpu_offload_supported":gpu,"actual_gpu_placement_verified":false,
            "threads_requested":self.threads,"num_ctx_requested":512,"num_batch_requested":512,"batch_size":self.batch_size,"batches":self.batches,
            "documents_completed":documents,"embedding_dimensions":self.dimensions,"input_tokens":tokens,
            "verification_ms":verify_ms,"warmup_ms":warmup_ms,"measured_ms":seconds*1000.0,
            "batch_p95_ms":p95(&mut samples),"documents_per_second":documents as f64/seconds,
            "input_tokens_per_second":tokens as f64/seconds,"admission_delta_verified":true
        }))
    }

    pub(super) async fn execute(self) -> Result<()> {
        println!(
            "{}",
            serde_json::to_string_pretty(&self.measure(&crate::base_url()).await?)?
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_is_unique_and_stable() {
        let docs: std::collections::HashSet<_> = (0..1320).map(document).collect();
        assert_eq!(docs.len(), 1320);
        assert_eq!(
            corpus_hash(1320),
            "sha256:b80446095b18139a6f760ebac79661c115a896ef5758d33e20a383de8be2d6e6"
        );
        assert_ne!(corpus_hash(1320), corpus_hash(1319));
        let mut samples = [3.0, 2.0, 5.0, 1.0, 4.0];
        assert_eq!(p95(&mut samples), 5.0);
    }

    #[test]
    fn rejects_wrong_vectors_and_unrelated_admission() {
        let good = json!({"model":"embed:latest","embeddings":[[0.1,0.2]],"prompt_eval_count":4});
        assert_eq!(embedding_tokens(&good, "embed:latest", 1, 2).unwrap(), 4);
        for bad in [
            json!({"model":"wrong","embeddings":[[0.1,0.2]],"prompt_eval_count":4}),
            json!({"model":"embed:latest","embeddings":[[0.1]],"prompt_eval_count":4}),
            json!({"model":"embed:latest","embeddings":[[0.1,null]],"prompt_eval_count":4}),
            json!({"model":"embed:latest","embeddings":[[0.1,0.2]],"prompt_eval_count":0}),
        ] {
            assert!(embedding_tokens(&bad, "embed:latest", 1, 2).is_err());
        }
        let a = Counts {
            accepted: 10,
            completed: 10,
            failed: 1,
            canceled: 0,
        };
        let b = Counts {
            accepted: 13,
            completed: 13,
            ..a
        };
        assert!(check_delta(a, b, 3).is_ok());
        assert!(check_delta(a, b, 2).is_err());
        assert!(check_delta(b, a, 3).is_err());
    }
}
