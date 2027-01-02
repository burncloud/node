use super::*;
use crate::p2p::PieceLayout;
use crate::p2p::lease::AssignmentScope;

const WALL: i64 = 1_800_000_000_000;
const ORIGIN: &str = "https://fixture.invalid:9000";

pub(super) fn fixture_binding() -> Result<Binding> {
    let h = |v: Value| -> Result<[u8; 32]> {
        URL_SAFE_NO_PAD
            .decode(digest(&v))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("fixture digest"))
    };
    let binding = Binding {
        challenge: [0x11; 32],
        scope: AssignmentScope {
            account: h(json!(["account", "fixture-account"]))?,
            workload: h(json!(["workload", "fixture-account", 42]))?,
            device: h(json!(["device", "fixture-account", "fixture-device"]))?,
            intent: h(json!(["intent", "fixture-account", "fixture-intent"]))?,
            assignment_epoch: 7,
            deployment_generation: 2,
            artifact_manifest: URL_SAFE_NO_PAD
                .decode("s9QqL7XUk0YWWdraLElF1EDiPQYl7zFnqIb4bVGKBfc")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("fixture digest"))?,
        },
    };
    assert!(Contract::new("http://fixture.invalid", 42, &binding).is_err());
    assert!(Contract::new("https://fixture.invalid/extra", 42, &binding).is_err());
    Ok(binding)
}
pub(super) fn fixture() -> Result<Contract> {
    Contract::new(ORIGIN, 42, &fixture_binding()?)
}
pub(super) fn tables() -> [String; 3] {
    std::array::from_fn(|i| format!("sha256:{:064x}", i + 1))
}
pub(super) fn fixture_links(
    c: &Contract,
    generation: u64,
    tables: &[String; 3],
) -> Result<[String; 3]> {
    let links = c
        .resources
        .iter()
        .zip(tables)
        .enumerate()
        .map(|(i, (r, t))| {
            Ticket {
                addr: iroh::EndpointAddr::new(
                    iroh::SecretKey::from_bytes(&[0x31 + i as u8; 32]).public(),
                )
                .with_ip_addr("127.0.0.1:12345".parse()?),
                cap: format!("{:064x}", 10 * generation + i as u64),
                content: Content {
                    digest: r.digest.clone(),
                    size: r.bytes,
                    index: t.clone(),
                    layout: PieceLayout::Legacy4MiB,
                },
            }
            .encode()
        })
        .collect::<Result<Vec<_>>>()?;
    links
        .try_into()
        .map_err(|_| anyhow::anyhow!("fixture links"))
}
fn request(
    c: &Contract,
    action: Action,
    generation: u64,
    sent: Instant,
    wall: i64,
    nonce: u8,
    activation: Option<Activation>,
) -> Result<Request> {
    c.request(
        action,
        generation,
        Stamp {
            wall_ms: wall,
            sent,
            nonce: [nonce; 32],
        },
        action.consent(),
        activation,
    )
}
fn grant(c: &Contract, r: &Request, table: &[String; 3]) -> Result<Value> {
    let generation = r.generation + 1;
    Ok(json!({"nonce":r.nonce,"server_time_ms":r.sent_ms+10,
        "status":{"binding":c.binding,"generation":generation,"status":"active"},
        "previous_status":(r.generation!=0).then(||json!({"binding":c.binding,"generation":r.generation,"status":"naturally_expired"})),
        "grant":{"binding":c.binding,"resources":c.resources,"receive_only":true,"generation":generation,
            "previous":(r.generation!=0).then_some(r.generation),"expires_at_ms":r.sent_ms+55_010,
            "links":fixture_links(c,generation,table)?}
    }))
}
fn first(c: &Contract, at: Instant) -> Result<CheckedGrant> {
    let r = request(c, Action::Authorize, 0, at, WALL, 1, None)?;
    let data = grant(c, &r, &tables())?;
    decoded(c, r, &data, at + Duration::from_millis(20), None)
}
fn decoded(
    c: &Contract,
    r: Request,
    data: &Value,
    at: Instant,
    old: Option<&Continuity>,
) -> Result<CheckedGrant> {
    check_grant(c, &r, &serde_json::to_vec(data)?, at, old)
}
pub(super) fn proof(c: &Contract) -> [VerifiedPart; 3] {
    let tables = tables();
    std::array::from_fn(|i| VerifiedPart {
        resource: c.resources[i].clone(),
        table: tables[i].clone(),
        complete: true,
        origin_bytes: 0,
    })
}

#[test]
fn console_86_exact_manifest_receipt_signature_and_action_shapes() -> Result<()> {
    let c = fixture()?;
    assert_eq!(c.files.iter().map(|x| x.1).sum::<u64>(), 3_154_468_385);
    let now = Instant::now();
    let g = first(&c, now)?.continuity;
    let a = c.activation(&g, [0x22; 32], &proof(&c))?;
    assert_eq!(a.receipt, "WHORQyHSep_ncyU7WJvovfMcwG3PKtd7xa2Ia5VB46A");
    let key = iroh::SecretKey::from_bytes(&[0x5a; 32]);
    for (action, generation, activation) in [
        (Action::Authorize, 0, None),
        (Action::Status, 1, None),
        (Action::Renew, 1, None),
        (Action::Revoke, 1, None),
        (Action::Activate, 1, Some(a.clone())),
    ] {
        let r = request(&c, action, generation, now, WALL, 9, activation)?;
        let body: Value = serde_json::from_slice(&r.body)?;
        assert_eq!(
            body.as_object().unwrap().len(),
            7 + usize::from(action.consent().is_some())
                + 2 * usize::from(action == Action::Activate)
        );
        assert_eq!(body["task"], 42);
        assert_eq!(body["generation"], generation);
        assert_eq!(body["local_consent"].as_str(), action.consent());
        let message = c.signing_message(&r);
        let prefix = format!(
            "burncloud/node/v1/resources/{}\nhttps://fixture.invalid:9000\n",
            action.path()
        );
        assert_eq!(&message[..prefix.len()], prefix.as_bytes());
        assert_eq!(&message[prefix.len()..], &r.body);
        let signature = key.sign(&message);
        let header = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        assert!(header.len() == 86 && !header.contains('='));
        key.public().verify(&message, &signature)?;
        let mut changed = message.clone();
        changed.push(b' ');
        assert!(key.public().verify(&changed, &signature).is_err());
    }
    let stamp = || Stamp {
        wall_ms: WALL,
        sent: now,
        nonce: [1; 32],
    };
    for (action, generation, consent, activation) in [
        (Action::Authorize, 0, None, None),
        (Action::Renew, 0, Some("receive_only"), None),
        (Action::Status, 1, Some("receive_only"), None),
        (Action::Activate, 2, Some("publish_verified"), Some(a)),
    ] {
        assert!(
            c.request(action, generation, stamp(), consent, activation)
                .is_err()
        );
    }
    Ok(())
}
#[test]
fn grant_requires_exact_correlation_resource_order_and_first_table_continuity() -> Result<()> {
    let c = fixture()?;
    let at = Instant::now();
    let received = first(&c, at)?;
    assert!(received.links.len() == 3 && received.continuity.generation == 1);
    assert_eq!(received.continuity.deadline, at + Duration::from_secs(55));
    for (field, wrong) in [
        ("/nonce", json!("wrong")),
        ("/server_time_ms", json!(WALL + 99_000)),
        ("/status/status", json!("revoked")),
        ("/status/generation", json!(2)),
        ("/grant/binding/challenge", json!("different")),
        ("/grant/resources/0/bytes", json!(1)),
        ("/grant/resources/2/source_version", json!("moving")),
        ("/grant/receive_only", json!(false)),
        ("/grant/generation", json!(2)),
        ("/grant/previous", json!(1)),
        ("/grant/expires_at_ms", json!(WALL + 7_201_000)),
    ] {
        let r = request(&c, Action::Authorize, 0, at, WALL, 2, None)?;
        let mut data = grant(&c, &r, &tables())?;
        *data.pointer_mut(field).unwrap() = wrong;
        assert!(decoded(&c, r, &data, at, None).is_err());
    }
    let r = request(&c, Action::Authorize, 0, at, WALL, 3, None)?;
    let mut data = grant(&c, &r, &tables())?;
    data["grant"]["links"].as_array_mut().unwrap().swap(0, 1);
    assert!(decoded(&c, r, &data, at, None).is_err());
    for field in ["previous_status", "nonce", "unexpected"] {
        let r = request(&c, Action::Authorize, 0, at, WALL, 4, None)?;
        let mut data = grant(&c, &r, &tables())?;
        if field == "unexpected" {
            data[field] = json!(true);
        } else {
            data.as_object_mut().unwrap().remove(field);
        }
        assert!(decoded(&c, r, &data, at, None).is_err());
    }
    let r = request(&c, Action::Authorize, 0, at, WALL, 5, None)?;
    let data = grant(&c, &r, &tables())?;
    let duplicate = format!("{{\"nonce\":\"bad\",{}", &data.to_string()[1..]);
    assert!(check_grant(&c, &r, duplicate.as_bytes(), at, None).is_err());
    let renewal = at + Duration::from_secs(55);
    let old = Some(&received.continuity);
    let r = request(&c, Action::Renew, 1, renewal, WALL + 55_000, 6, None)?;
    let data = grant(&c, &r, &tables())?;
    let next = decoded(&c, r, &data, renewal, old)?;
    assert!(next.continuity.generation == 2 && next.continuity.seen.len() == 6);
    let r = request(&c, Action::Renew, 1, renewal, WALL + 55_000, 7, None)?;
    let mut data = grant(&c, &r, &tables())?;
    data["grant"]["links"] = json!(received.links);
    assert!(decoded(&c, r, &data, renewal, old).is_err());
    let r = request(&c, Action::Renew, 1, renewal, WALL + 55_000, 8, None)?;
    let mut changed = tables();
    changed[1] = format!("sha256:{:064x}", 99);
    let data = grant(&c, &r, &changed)?;
    assert!(decoded(&c, r, &data, renewal, old).is_err());
    let early = renewal - Duration::from_secs(1);
    let r = request(&c, Action::Renew, 1, early, WALL + 54_000, 9, None)?;
    let data = grant(&c, &r, &tables())?;
    assert!(decoded(&c, r, &data, renewal, old).is_err());
    let r = request(&c, Action::Renew, 1, renewal, WALL + 55_000, 10, None)?;
    let mut data = grant(&c, &r, &tables())?;
    data["previous_status"]["status"] = json!("revoked");
    assert!(decoded(&c, r, &data, renewal, old).is_err());
    Ok(())
}

#[test]
fn activation_is_complete_receipt_and_idempotent_decision_with_fresh_nonce() -> Result<()> {
    let c = fixture()?;
    let now = Instant::now();
    let g = first(&c, now)?.continuity;
    let a = c.activation(&g, [0x22; 32], &proof(&c))?;
    for i in 0..3 {
        let mut p = proof(&c);
        p[i].complete = false;
        assert!(c.activation(&g, [0x22; 32], &p).is_err());
        let mut p = proof(&c);
        p[i].origin_bytes = 1;
        assert!(c.activation(&g, [0x22; 32], &p).is_err());
        let mut p = proof(&c);
        p[i].table = format!("sha256:{:064x}", 99);
        assert!(c.activation(&g, [0x22; 32], &p).is_err());
    }
    let reply = |r: &Request, server_ms: i64| {
        json!({"nonce":r.nonce,"server_time_ms":server_ms,
        "status":{"binding":c.binding,"generation":1,"status":"active"},"expires_at_ms":g.expires_at_ms,
        "publish":true,"activation_id":a.id,"verified_receipt_digest":a.receipt,"activated_at_ms":WALL+1_000})
    };
    let sent = now + Duration::from_secs(1);
    let r = request(
        &c,
        Action::Activate,
        1,
        sent,
        WALL + 1000,
        20,
        Some(a.clone()),
    )?;
    let data = reply(&r, WALL + 1000);
    let first = check_activation(&c, r, &serde_json::to_vec(&data)?, sent, &g, None)?;
    let sent = sent + Duration::from_secs(1);
    let retry = request(
        &c,
        Action::Activate,
        1,
        sent,
        WALL + 2000,
        21,
        Some(a.clone()),
    )?;
    let retry_data = reply(&retry, WALL + 2000);
    let again = check_activation(
        &c,
        retry,
        &serde_json::to_vec(&retry_data)?,
        sent,
        &g,
        Some(&first),
    )?;
    assert_eq!(first.activated_at_ms, again.activated_at_ms);
    assert_eq!(first.end, again.end);
    assert!(again.activation == first.activation);
    for (field, wrong) in [
        ("/nonce", data["nonce"].clone()),
        ("/activation_id", json!("different")),
        ("/verified_receipt_digest", json!("different")),
        ("/activated_at_ms", json!(WALL + 1500)),
        ("/expires_at_ms", json!(g.expires_at_ms + 1)),
        ("/status/status", json!("revoked")),
        ("/publish", json!(false)),
    ] {
        let r = request(
            &c,
            Action::Activate,
            1,
            sent,
            WALL + 2000,
            22,
            Some(a.clone()),
        )?;
        let mut response = reply(&r, WALL + 2000);
        *response.pointer_mut(field).unwrap() = wrong;
        assert!(
            check_activation(
                &c,
                r,
                &serde_json::to_vec(&response)?,
                sent,
                &g,
                Some(&first)
            )
            .is_err()
        );
    }
    let expired = g.deadline;
    let r = request(
        &c,
        Action::Activate,
        1,
        expired,
        WALL + 55_000,
        23,
        Some(a.clone()),
    )?;
    let data = reply(&r, WALL + 55_000);
    assert!(
        check_activation(
            &c,
            r,
            &serde_json::to_vec(&data)?,
            expired,
            &g,
            Some(&first)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn status_does_not_extend_grant_and_terminal_response_cannot_carry_publish() -> Result<()> {
    let c = fixture()?;
    let now = Instant::now();
    let grant = first(&c, now)?.continuity;
    let r = request(&c, Action::Status, 1, now, WALL, 32, None)?;
    let active = json!({"nonce":r.nonce,"server_time_ms":WALL,"status":{"binding":c.binding,"generation":1,"status":"active"},
        "expires_at_ms":grant.expires_at_ms,"publish":false});
    assert!(check_status(&c, &r, &serde_json::to_vec(&active)?, now, &grant)? == State::Active);
    let r = request(&c, Action::Status, 1, now, WALL, 32, None)?;
    let mut extended = active.clone();
    extended["expires_at_ms"] = json!(grant.expires_at_ms + 1);
    assert!(check_status(&c, &r, &serde_json::to_vec(&extended)?, now, &grant).is_err());
    let r = request(&c, Action::Revoke, 1, now, WALL, 33, None)?;
    let revoked = json!({"nonce":r.nonce,"server_time_ms":WALL,"status":{"binding":c.binding,"generation":1,"status":"revoked"}});
    assert!(check_status(&c, &r, &serde_json::to_vec(&revoked)?, now, &grant)? == State::Revoked);
    let r = request(&c, Action::Revoke, 1, now, WALL, 33, None)?;
    let mut bad = revoked.clone();
    bad["publish"] = json!(true);
    assert!(check_status(&c, &r, &serde_json::to_vec(&bad)?, now, &grant).is_err());
    Ok(())
}

#[test]
fn signed_clock_arithmetic_extremes_fail_closed() -> Result<()> {
    let c = fixture()?;
    let at = Instant::now();
    let r = request(&c, Action::Status, 1, at, WALL, 41, None)?;
    assert!(deadline(&r, i64::MIN, i64::MAX, at).is_err());
    assert!(deadline(&r, WALL, WALL - 1, at).is_err());
    assert!(deadline(&r, WALL, WALL + 7_200_001, at).is_err());
    assert!(deadline(&r, WALL, WALL + 1, at + Duration::from_millis(1)).is_err());
    assert!(correlation(&r, &r.nonce, i64::MAX, at).is_err());
    assert!(correlation(&r, &r.nonce, WALL, at + Duration::from_secs(16)).is_err());
    Ok(())
}
