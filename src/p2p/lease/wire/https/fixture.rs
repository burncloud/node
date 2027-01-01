//! Synthetic test-only Ed25519 certificates; intentionally public, never trust in production.
pub(super) const CA: &str = "MIIBDzCBwqADAgECAgEBMAUGAytlcDAmMSQwIgYDVQQDDBtCdXJuQ2xvdWQgc3ludGhldGljIHRlc3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMCYxJDAiBgNVBAMMG0J1cm5DbG91ZCBzeW50aGV0aWMgdGVzdCBDQTAqMAUGAytlcAMhAK8Go+MpFxTk81bBnJsVzRlR7G5mYqp3vgdUfyiTgzQdoxMwETAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBACrhpG4mfwY4ZAUMtVtwxLICChjpiu1vCLMmuVzHF9TgjQPmHjd08AwYCe4vA6aCiW0ps6roNLO749WELLzotQw=";
const LEAF: &str = "MIIBIDCB06ADAgECAgECMAUGAytlcDAmMSQwIgYDVQQDDBtCdXJuQ2xvdWQgc3ludGhldGljIHRlc3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTAqMAUGAytlcAMhAC3wQSXwAVr7R86FOu+HcglP+UmMFMsbnhKXPCkn2g+mozYwNDAMBgNVHRMBAf8EAjAAMA8GA1UdEQQIMAaHBH8AAAEwEwYDVR0lBAwwCgYIKwYBBQUHAwEwBQYDK2VwA0EAhtyelLKPWAMuwGpjoTrGBsXuqLw+Eq3P4FYjN4Shy7X3QlKmwr+gGxgA+V1n3Rc6hbYi7+YYwiX62kDLU+xvCg==";
const OTHER: &str = "MIIBIzCB1qADAgECAgEDMAUGAytlcDAwMS4wLAYDVQQDDCVCdXJuQ2xvdWQgdW5yZWxhdGVkIHN5bnRoZXRpYyB0ZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAwMDAwWjAwMS4wLAYDVQQDDCVCdXJuQ2xvdWQgdW5yZWxhdGVkIHN5bnRoZXRpYyB0ZXN0IENBMCowBQYDK2VwAyEAp/bfr484uJuozmSbWU+R5NAf3Ff5yUk99DteUKmYc2ejEzARMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EANAVtsD1ODFvaJ02UvYeg85GYZKO07JEBP+QUzM9sutYbY4LkicSRet6bjjk2wQHcjmJnZ11wWJYez76PybhVAA==";
use super::*;
use anyhow::Context;
use base64::engine::general_purpose::STANDARD;
use noq_proto::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
struct Authority {
    origin: String,
    contract: Arc<Contract>,
    generation: u64,
    until: i64,
    binding: Option<Value>,
    revoked: bool,
    decision: Option<Value>,
    nonces: BTreeSet<String>,
    mode: String,
    events: Vec<String>,
    unexpected: bool,
}
fn now_ms() -> Result<i64> {
    Ok(i64::try_from(
        time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000,
    )?)
}
fn reply(code: u16, body: Value, mime: &str, location: Option<&str>) -> Vec<u8> {
    let bytes = body.to_string().into_bytes();
    let extra = location.map_or(String::new(), |x| format!("Location: {x}\r\n"));
    [format!("HTTP/1.1 {code} Fixture\r\nContent-Type: {mime}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",bytes.len()).into_bytes(),bytes].concat()
}
const JSON: &str = "application/json; charset=utf-8";
fn read_request(
    stream: &mut impl Read,
) -> Result<(String, std::collections::BTreeMap<String, String>, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut lines = (&mut reader).lines();
    let first = lines.next().transpose()?.context("fixture request line")?;
    let path = first
        .strip_prefix("POST ")
        .and_then(|x| x.strip_suffix(" HTTP/1.1"))
        .context("fixture request line")?
        .to_owned();
    let mut headers = std::collections::BTreeMap::<String, String>::new();
    let mut total = first.len();
    for line in lines {
        let line = line?;
        if line.is_empty() {
            break;
        }
        total += line.len();
        ensure!(total <= 32 * 1024, "fixture headers too large");
        let (k, v) = line.split_once(':').context("fixture header")?;
        ensure!(
            headers
                .insert(k.to_ascii_lowercase(), v.trim().into())
                .is_none(),
            "fixture duplicate header"
        );
    }
    let n: usize = headers
        .get("content-length")
        .context("fixture length")?
        .parse()?;
    ensure!((1..=16 * 1024).contains(&n), "fixture request length");
    let mut body = vec![0; n];
    reader.read_exact(&mut body)?;
    Ok((path, headers, body))
}
fn signed(origin: &str, action: &str, signature: &str, body: &[u8]) -> Result<()> {
    ensure!(
        signature.len() == 86 && !signature.contains('='),
        "fixture signature format"
    );
    let prefix = format!("burncloud/node/v1/resources/{action}\n{origin}\n");
    let transcript = [prefix.as_bytes(), body].concat();
    let key = iroh::SecretKey::from_bytes(&[0x5a; 32]).public();
    let provider = iroh::tls::default_provider();
    let algorithm = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(s, _)| *s == rustls::SignatureScheme::ED25519)
        .and_then(|(_, a)| a.first())
        .context("fixture independent verifier unavailable")?;
    algorithm
        .verify_signature(
            key.as_bytes(),
            &transcript,
            &URL_SAFE_NO_PAD.decode(signature)?,
        )
        .map_err(|_| anyhow::anyhow!("fixture signature refused"))
}
impl Authority {
    fn handle(&mut self, stream: &mut impl Read) -> Result<Option<Vec<u8>>> {
        let (path, headers, body) = read_request(stream)?;
        let Some(action) = path
            .strip_prefix("/node/v1/resources/")
            .filter(|s| ["authorize", "status", "renew", "revoke", "activate"].contains(s))
        else {
            self.unexpected = true;
            return Ok(Some(reply(404, Value::Null, JSON, None)));
        };
        self.events.push(action.into());
        let q: Value = serde_json::from_slice(&body)?;
        let header = |name: &str| headers.get(name).map(String::as_str);
        signed(
            &self.origin,
            action,
            header("x-burncloud-device-signature").context("fixture signature missing")?,
            &body,
        )?;
        ensure!(
            header("content-type") == Some("application/json")
                && ["authorization", "cookie", "origin"]
                    .iter()
                    .all(|k| !headers.contains_key(*k))
                && q["task"] == 42
                && q["binding"]["scope"] == json!(self.contract.binding.scope)
                && q["resources"] == json!(self.contract.resources)
                && q["receive_only"] == true,
            "fixture request binding"
        );
        let at = now_ms()?;
        let nonce = q["nonce"].as_str().context("fixture nonce")?;
        ensure!(
            nonce.len() == 64
                && self.nonces.insert(nonce.into())
                && q["sent_ms"]
                    .as_i64()
                    .is_some_and(|t| at.abs_diff(t) <= 15000),
            "fixture replay or time"
        );
        let consent = match action {
            "authorize" | "renew" => Some("receive_only"),
            "activate" => Some("publish_verified"),
            _ => None,
        };
        ensure!(q["local_consent"].as_str() == consent, "fixture consent");
        match self.mode.as_str(){
            "redirect"=>return Ok(Some(reply(307,Value::Null,JSON,Some(&format!("{}/unexpected",self.origin))))),
            "status_error"=>return Ok(Some(reply(503,Value::Null,JSON,None))),
            "content_type"=>return Ok(Some(reply(200,Value::Null,"text/plain",None))),
            "oversize"=>return Ok(Some([b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".to_vec(),vec![b'x';65537]].concat())),
            "wrong_nonce"=>return Ok(Some(reply(200,json!({"nonce":"wrong"}),JSON,None))),
            _=>{}
        }
        let old = q["generation"].as_u64().context("fixture generation")?;
        let status = |generation: u64, state: &str| json!({"binding":q["binding"],"generation":generation,"status":state});
        let envelope = |mut data: Value| {
            data["nonce"] = json!(nonce);
            data["server_time_ms"] = json!(at);
            Some(reply(200, data, JSON, None))
        };
        let first = action == "authorize" && self.generation == 0 && old == 0;
        if first {
            self.binding = Some(q["binding"].clone());
        }
        ensure!(
            self.binding.as_ref() == Some(&q["binding"]) && old <= self.generation,
            "fixture assignment changed"
        );
        if action == "revoke" {
            self.revoked = true;
        }
        if self.revoked {
            return Ok(envelope(json!({"status":status(old,"revoked")})));
        }
        if action == "status" {
            return Ok(
                if old < self.generation || at >= self.until && self.mode != "late_active" {
                    envelope(json!({"status":status(old,"naturally_expired")}))
                } else {
                    envelope(
                        json!({"status":status(old,"active"),"expires_at_ms":self.until,"publish":false}),
                    )
                },
            );
        }
        if first || action == "renew" && old == 1 && self.generation == 1 && at >= self.until {
            self.generation = old + 1;
            self.until = at + if first { 1200 } else { 7000 };
            let previous = (!first).then_some(old);
            return Ok(envelope(
                json!({"status":status(self.generation,"active"),"previous_status":previous.map(|n|status(n,"naturally_expired")),
                "grant":{"binding":q["binding"],"resources":self.contract.resources,"receive_only":true,"generation":self.generation,
                "previous":previous,"expires_at_ms":self.until,"links":fixture_links(&self.contract,self.generation,&tables())?}}),
            ));
        }
        if action == "activate" && old == self.generation && at < self.until {
            let id = q["activation_id"]
                .as_str()
                .context("fixture activation id")?;
            let receipt = digest(&json!([
                "burncloud/d12/verified/v1",
                42,
                q["binding"],
                old,
                id,
                self.contract.files,
                self.contract.resources,
                tables(),
                [true, true, true]
            ]));
            ensure!(
                q["verified_receipt_digest"] == receipt,
                "fixture receipt mismatch"
            );
            if self.decision.is_none() {
                self.decision = Some(
                    json!({"activation_id":id,"verified_receipt_digest":receipt,"activated_at_ms":at}),
                );
                if self.mode == "drop_activation" {
                    return Ok(None);
                }
            }
            let mut d = self.decision.clone().context("fixture decision missing")?;
            ensure!(
                d["activation_id"] == id && d["verified_receipt_digest"] == receipt,
                "fixture second activation"
            );
            d["status"] = status(old, "active");
            d["expires_at_ms"] = json!(self.until);
            d["publish"] = json!(true);
            return Ok(envelope(d));
        }
        Ok(Some(reply(409, Value::Null, JSON, None)))
    }
}
pub(super) struct Fixture {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    server: Arc<StdMutex<Authority>>,
    pub(super) origin: String,
    pub(super) contract: Arc<Contract>,
    pub(super) scope: AssignmentScope,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
fn fixture_key() -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[0x5a; 32])
}
impl Fixture {
    pub(super) fn start() -> Result<Self> {
        let contract = Arc::new(fixture()?);
        let scope = fixture_binding()?.scope;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let origin = format!("https://{}", listener.local_addr()?);
        let key = [
            hex::decode("302e020100300506032b657004220420")?,
            vec![0x62; 32],
        ]
        .concat();
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(iroh::tls::default_provider())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(STANDARD.decode(LEAF)?)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
                )?,
        );
        let server = Arc::new(StdMutex::new(Authority {
            origin: origin.clone(),
            contract: contract.clone(),
            generation: 0,
            until: 0,
            binding: None,
            revoked: false,
            decision: None,
            nonces: BTreeSet::new(),
            mode: "normal".into(),
            events: Vec::new(),
            unexpected: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let running = stop.clone();
        let state = server.clone();
        let thread = thread::spawn(move || {
            while !running.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
                        if let Ok(connection) = rustls::ServerConnection::new(config.clone()) {
                            let mut stream = rustls::StreamOwned::new(connection, socket);
                            if let Ok(mut state) = state.lock()
                                && let Ok(Some(bytes)) = state.handle(&mut stream)
                            {
                                let _ = stream.write_all(&bytes);
                                let _ = stream.flush();
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => return,
                }
            }
        });
        Ok(Self {
            stop,
            thread: Some(thread),
            server,
            origin,
            contract,
            scope,
        })
    }
    pub(super) fn trust(&self, other: bool) -> Result<Trust> {
        let ca = if other { OTHER } else { CA };
        Ok(Trust {
            origin: self.origin.clone(),
            authority_ca: Certificate::from_der(&STANDARD.decode(ca)?)?,
            device_key: fixture_key(),
            task: 42,
            scope: self.scope.clone(),
        })
    }
    pub(super) fn provider(&self) -> Result<HttpsProvider> {
        HttpsProvider::new(self.trust(false)?, Some(ReceiveApproval))
    }
    fn state(&self) -> Result<std::sync::MutexGuard<'_, Authority>> {
        self.server
            .lock()
            .map_err(|_| anyhow::anyhow!("fixture state"))
    }
    pub(super) fn mode(&self, value: &str) -> Result<()> {
        self.state()?.mode = value.into();
        Ok(())
    }
    pub(super) fn events(&self) -> Result<String> {
        Ok(self.state()?.events.join("\n"))
    }
    pub(super) fn decisions(&self) -> Result<usize> {
        Ok(usize::from(self.state()?.decision.is_some()))
    }
    pub(super) fn unexpected(&self) -> Result<bool> {
        Ok(self.state()?.unexpected)
    }
}
