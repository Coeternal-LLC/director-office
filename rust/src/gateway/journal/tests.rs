//! Synthetic signed entries. No model, real supplier or company data is used.
use super::*;
use crate::{signing, store::Store};
use std::{path::Path, sync::Barrier, thread};

const MANAGER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn signed(dir: &Path) -> Result<Core> {
    let charter = dir.join("charter");
    fs::write(&charter, "fixture")?;
    let office = Core::fixture(&dir.join("data"), charter)?;
    office.gateway_validate()?;
    Ok(office)
}

fn proposal(id: Option<&str>) -> Value {
    let (method, path) = if id.is_some() {
        ("POST", "/draft")
    } else {
        ("GET", "/catalog")
    };
    let scope = json!({"schema":"office-supplier/v1","method":method,"path":path,
        "account":"lab","origin":"http://127.0.0.1:59599"});
    let mut p = json!({"kind":GRANT,"scope":scope,"scope_sha256":jcs::hash(&scope).unwrap(),
        "manager_sha256":jcs::sha256(MANAGER.as_bytes()),"expires_ms":1u64 << 52,
        "body_sha256":null,"operation_id":id});
    if id.is_some() {
        p["body"] = json!({"shop":"lab","artwork":"demo","publish":false,"variants":["A"]});
        p["body_sha256"] = jcs::hash(&p["body"]).unwrap().into();
    }
    p
}

fn parameters(p: &Value) -> Value {
    let tool = if p["operation_id"].is_null() {
        "gateway_catalog"
    } else {
        "gateway_draft"
    };
    json!({"kind":approval::PARAMETERS,"tools":{(tool):{
        "scope_sha256":p["scope_sha256"],"manager_sha256":p["manager_sha256"]
    }}})
}

fn decide(core: &Core, context: Value, verdict: &str) -> Result<usize> {
    let _writer = core.lock.lock().unwrap();
    let intent = decision_intent(core, context)?;
    decision_result(core, intent, verdict)
}

fn decision_intent(core: &Core, context: Value) -> Result<usize> {
    let bundle = json!({"charter":{"sha256":jcs::sha256(&fs::read(&core.charter)?)},
        "request":{"question":"Approve?", "context":context}});
    let intent = core.append_locked(
        json!({"kind":"intent","operation":"decide","action":"Director call",
        "role":"director","system":"model","via":"fixture","outcome":"pending",
        "input":bundle,"reference": jcs::hash(&bundle)?}),
    )?;
    Ok(entry::int(&intent["seq"]).unwrap())
}

fn decision_result(core: &Core, intent: usize, verdict: &str) -> Result<usize> {
    let result = core.append_locked(
        json!({"kind":"result","operation":"decide","action":"Director call",
        "role":"director","system":"model","via":"fixture","outcome":"success",
        "refers_to":completes(intent),
        "output":{"content":format!("DECISION: {verdict}")}}),
    )?;
    Ok(entry::int(&result["seq"]).unwrap())
}

fn approve(office: &Core, p: &Value) -> Result<usize> {
    decide(office, json!({"proposal":p}), "authorize")
}

fn reserve<'a>(office: &'a Core, seq: usize, p: &Value) -> Result<Reservation<'a>> {
    let reservation = office.gateway_reserve(
        seq,
        &p["scope"],
        str(&p["manager_sha256"]),
        p.get("body").map(jcs::encode).transpose()?,
    )?;
    let rows = office.store.all();
    let intent = &rows[reservation.seq()];
    assert_eq!(intent["input"]["operation_id"], p["operation_id"]);
    assert_eq!(intent["input"]["scope_sha256"], p["scope_sha256"]);
    assert_eq!(intent["signatures"].as_array().unwrap().len(), 2);
    Ok(reservation)
}

fn receipt(p: &Value) -> Value {
    json!({"operation_id":p["operation_id"],"account":p["scope"]["account"],
        "body_sha256":p["body_sha256"],"status":"accepted","receipt_id":"receipt-1"})
}

#[test]
fn proposal_requires_visible_scope_and_exact_public_body() -> Result<()> {
    let id = jcs::sha256(b"operation");
    let draft = proposal(Some(&id));
    check_proposal(&draft)?;
    for field in [
        "scope",
        "manager_sha256",
        "operation_id",
        "body",
        "body_sha256",
        "expires_ms",
    ] {
        let mut bad = draft.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(check_proposal(&bad).is_err(), "{field}");
    }
    for (field, value) in [
        ("scope", json!({"method":"POST","path":"/other"})),
        ("body", json!({"text":"different draft"})),
        ("operation_id", json!(id.to_uppercase())),
        ("manager_sha256", json!("short")),
        ("expires_ms", json!(0.125)),
        ("unexpected", Value::Null),
    ] {
        let mut bad = draft.clone();
        bad[field] = value;
        assert!(check_proposal(&bad).is_err(), "{field}");
    }
    let mut read = proposal(None);
    check_proposal(&read)?;
    read["body"] = Value::Null;
    check_proposal(&read)?;
    read["body"] = json!({});
    assert!(check_proposal(&read).is_err());
    check_proposal(&json!({"kind":REVOKE,"authorization_seq":1}))?;
    assert!(check_proposal(&json!({"kind":REVOKE,"authorization_seq":"1"})).is_err());
    assert!(!unambiguous(
        &json!({"output":{"content":"DECISION: authorize\n **DECISION: refuse**"}})
    ));
    Ok(())
}

#[test]
fn exact_delegation_must_precede_and_outlast_each_approval() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let p = proposal(None);
    let premature = approve(&office, &p)?;
    assert!(reserve(&office, premature, &p).is_err());
    let params = parameters(&p);
    let delegation = approve(&office, &params)?;
    assert!(reserve(&office, premature, &p).is_err());
    let mut expired = p.clone();
    expired["expires_ms"] = json!(1);
    let old = approve(&office, &expired)?;
    assert!(reserve(&office, old, &expired).is_err());

    let fresh = approve(&office, &p)?;
    let reservation = reserve(&office, fresh, &p)?;
    let intent = reservation.seq();
    office.gateway_current(intent)?;

    // Exercise the inner authorization checks separately from signature
    // validation against alternate histories. None is written to the store.
    let snapshot = office.store.all();
    let input = &snapshot[intent]["input"];
    for key in ["scope_sha256", "manager_sha256", "extra"] {
        let mut rows = snapshot.clone();
        rows[delegation - 1]["input"]["request"]["context"]["proposal"]["tools"]["gateway_catalog"]
            [key] = jcs::sha256(b"different").into();
        assert!(office.gateway_authorized(&rows, input).is_err());
    }
    for target in [delegation, fresh, fresh - 1] {
        let mut rows = snapshot.clone();
        rows.push(json!({"refers_to":{"relation":"corrects","seq":target}}));
        rows.push(json!({"refers_to":{"relation":"follows","seq":target}}));
        assert!(office.gateway_authorized(&rows, input).is_err());
    }
    approve(&office, &params)?;
    assert!(office.gateway_current(intent).is_err());
    assert!(matches!(
        reservation.dispatch(|_| panic!("retired grant dispatched")),
        Outcome::Withheld
    ));
    assert!(reserve(&office, fresh, &p).is_err());
    office.gateway_validate()?;

    // A technically valid chain by a different signer is insufficient.
    let mut office = office;
    office.signer = Some(signing::Signer::new(&[21; 32], signing::new_slh_key())?);
    assert!(office.gateway_validate().is_err());
    Ok(())
}

#[test]
fn manager_replacement_requires_fresh_parameters_and_grant() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let p = proposal(None);
    let params = parameters(&p);
    approve(&office, &params)?;
    let approved = approve(&office, &p)?;
    let pending = reserve(&office, approved, &p)?.seq();
    office.gateway_current(pending)?;
    for verdict in ["replace", "retain"] {
        decide(
            &office,
            json!({"review_of":{
                "manager_id":"fixture","from_seq":0,"to_seq":pending
            }}),
            verdict,
        )?;
        assert!(office.gateway_current(pending).is_err());
        assert!(reserve(&office, approved, &p).is_err());
    }
    approve(&office, &params)?;
    assert!(reserve(&office, approved, &p).is_err());
    let fresh = approve(&office, &p)?;
    office.gateway_current(reserve(&office, fresh, &p)?.seq())?;
    Ok(())
}

#[test]
fn reusable_reads_require_current_decision_until_dispatch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let read = proposal(None);
    approve(&office, &parameters(&read))?;
    let approval = approve(&office, &read)?;
    let reservation = reserve(&office, approval, &read)?;
    let first = reservation.seq();
    office.gateway_current(first)?;
    assert!(
        office
            .gateway_pending(first, &read["scope"], first + 1)
            .is_err()
    );
    let answer = json!({"items":["A"]});
    assert!(matches!(reservation.dispatch(|act| {
        assert!(matches!(act, Act::Catalog));
        assert!(office.lock.try_lock().is_ok(), "writer held over supplier I/O");
        Ok(answer.clone())
    }), Outcome::Success { reply, receipt_sha256 }
        if reply == answer && receipt_sha256 == jcs::hash(&answer)?));
    assert!(office.gateway_current(first).is_err());
    assert!(reserve(&office, approval - 1, &read).is_err());
    let mut wrong = read.clone();
    wrong["manager_sha256"] = jcs::sha256(b"another").into();
    assert!(reserve(&office, approval, &wrong).is_err());
    for field in ["method", "path", "account", "origin"] {
        let mut wrong = read.clone();
        wrong["scope"][field] = json!("another");
        assert!(reserve(&office, approval, &wrong).is_err());
    }
    let next = reserve(&office, approval, &read)?;
    fs::write(&office.charter, "amended")?;
    assert!(office.gateway_current(next.seq()).is_err());
    fs::write(&office.charter, "fixture")?;
    office.gateway_current(next.seq())?;
    approve(
        &office,
        &json!({"kind":REVOKE,"authorization_seq":approval}),
    )?;
    assert!(office.gateway_current(next.seq()).is_err());
    assert!(reserve(&office, approval, &read).is_err());
    assert!(matches!(
        next.dispatch(|_| panic!("revoked read dispatched")),
        Outcome::Withheld
    ));
    let last = office.store.last().unwrap();
    assert_eq!(last["outcome"], "failure");
    assert!(last["output"]["receipt_sha256"].is_null());
    office.gateway_validate()?;
    Ok(())
}

#[test]
fn abandoned_reservation_stays_spent_and_becomes_lookup_only_after_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let boot = office.store.len();
    let draft = proposal(Some(&jcs::sha256(b"abandoned")));
    let scope = &draft["scope"];
    let hash = str(&draft["scope_sha256"]);
    approve(&office, &parameters(&draft))?;
    let approval = approve(&office, &draft)?;
    let intent = reserve(&office, approval, &draft)?.seq();
    assert!(office.gateway_pending(intent, scope, boot).is_err());
    assert!(office.gateway_outstanding(hash, boot)?.is_empty());
    assert!(reserve(&office, approval, &draft).is_err());

    drop(office);
    let office = signed(dir.path())?;
    let boot = office.store.len();
    assert!(reserve(&office, approval, &draft).is_err());
    assert_eq!(office.gateway_outstanding(hash, boot)?, vec![intent]);
    let pending = office.gateway_pending(intent, scope, boot)?;
    assert_eq!(pending.operation_id(), draft["operation_id"]);
    assert!(pending.confirm(&json!({})).is_err());
    assert_eq!(office.gateway_outstanding(hash, boot)?, vec![intent]);
    Ok(())
}

#[test]
fn accepted_reply_with_failed_result_append_is_unknown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let draft = proposal(Some(&jcs::sha256(b"journal unavailable")));
    approve(&office, &parameters(&draft))?;
    let approval = approve(&office, &draft)?;
    let reservation = reserve(&office, approval, &draft)?;
    let intent = reservation.seq();

    // Deny the next append only after the transport has accepted the act.
    let log = dir.path().join("data/entries.jsonl");
    let saved = dir.path().join("saved");
    let outcome = reservation.dispatch(|act| {
        assert!(matches!(act, Act::Draft { .. }));
        assert!(office.lock.try_lock().is_ok());
        fs::rename(&log, &saved).unwrap();
        fs::create_dir(&log).unwrap();
        Ok(receipt(&draft))
    });
    fs::remove_dir(&log)?;
    fs::rename(saved, log)?;
    assert!(matches!(outcome, Outcome::Unknown));
    assert_eq!(office.store.len(), intent + 1);
    assert!(reserve(&office, approval, &draft).is_err());
    office.gateway_validate()?;
    Ok(())
}

#[test]
fn concurrent_reservation_survives_restart_unknown_and_reapproval() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let id = jcs::sha256(b"operation 1");
    let draft = proposal(Some(&id));
    approve(&office, &parameters(&draft))?;
    let seq = approve(&office, &draft)?;
    let mut changed = draft.clone();
    changed["body"]["variants"] = json!(["B"]);
    assert!(reserve(&office, seq, &changed).is_err());
    assert!(
        office
            .gateway_reserve(seq, &draft["scope"], str(&draft["manager_sha256"]), None)
            .is_err()
    );
    let mut changed = draft.clone();
    changed["scope"]["account"] = json!("different");
    assert!(reserve(&office, seq, &changed).is_err());
    let barrier = Barrier::new(2);
    let contenders = thread::scope(|s| {
        let run = || {
            barrier.wait();
            reserve(&office, seq, &draft)
        };
        let first = s.spawn(run);
        let second = s.spawn(run);
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winners: Vec<_> = contenders.into_iter().filter_map(Result::ok).collect();
    assert_eq!(winners.len(), 1);
    let reservation = winners.into_iter().next().unwrap();
    let intent = reservation.seq();
    office.gateway_current(intent)?;
    let scope = &draft["scope"];
    let snapshot = office.store.all();
    for field in ["body_sha256", "operation_id"] {
        let mut altered = snapshot[intent]["input"].clone();
        altered[field] = jcs::sha256(b"another").into();
        assert!(office.gateway_authorized(&snapshot, &altered).is_err());
    }
    let mut wrong = scope.clone();
    wrong["account"] = json!("other");
    assert!(office.gateway_pending(intent, &wrong, intent + 1).is_err());
    let outcome = reservation.dispatch(|act| {
        let Act::Draft { operation_id, body } = act else {
            panic!("wrong route")
        };
        assert_eq!(operation_id, id);
        assert_eq!(body, jcs::encode(&draft["body"])?);
        let mut bad = receipt(&draft);
        bad["account"] = json!("other");
        Ok(bad)
    });
    assert!(matches!(outcome, Outcome::Unknown));
    assert_eq!(office.store.last().unwrap()["outcome"], "unknown");
    assert!(office.gateway_current(intent).is_err());
    drop(office);
    let office = signed(dir.path())?;
    office.gateway_validate()?;
    assert_eq!(office.gateway_pending(intent, scope, 0)?.operation_id(), id);
    let again = approve(&office, &draft)?;
    assert!(reserve(&office, again, &draft).is_err());
    let answer = receipt(&draft);
    let another = jcs::sha256(b"operation 2");
    let pending = office.gateway_pending(intent, scope, 0)?;
    let duplicate = office.gateway_pending(intent, scope, 0)?;
    let conflicting = office.gateway_pending(intent, scope, 0)?;
    for field in ["operation_id", "body_sha256", "account", "status"] {
        let mut bad = answer.clone();
        bad[field] = json!(another);
        assert!(
            office
                .gateway_pending(intent, scope, 0)?
                .confirm(&bad)
                .is_err()
        );
    }
    let settled = pending.confirm(&answer)?;
    assert_eq!(settled["kind"], "attestation");
    assert_eq!(settled["output"]["receipt_sha256"], jcs::hash(&answer)?);
    assert_eq!(duplicate.confirm(&answer)?, settled);
    let mut bad = answer.clone();
    bad["receipt_id"] = json!("conflicting");
    assert!(conflicting.confirm(&bad).is_err());
    assert!(office.gateway_pending(intent, scope, 0).is_err());
    assert!(office.gateway_result(intent, &Outcome::Unknown).is_err());
    assert!(reserve(&office, again, &draft).is_err());
    let same_body = proposal(Some(&another));
    assert_eq!(same_body["body_sha256"], draft["body_sha256"]);
    let distinct = approve(&office, &same_body)?;
    let second = reserve(&office, distinct, &same_body)?;
    let second_seq = second.seq();
    fs::write(&office.charter, "amended")?;
    assert!(matches!(
        second.dispatch(|_| panic!("revoked draft dispatched")),
        Outcome::Withheld
    ));
    fs::write(&office.charter, "fixture")?;
    assert!(reserve(&office, distinct, &same_body).is_err());
    assert!(
        office
            .gateway_pending(second_seq, scope, second_seq + 1)
            .is_err()
    );
    let start = std::time::Instant::now();
    office.gateway_validate()?;
    eprintln!(
        "verified {} signed entries in {:?}",
        office.store.len(),
        start.elapsed()
    );
    let mut rows = office.store.all();
    rows[seq]["output"]["content"] = "DECISION: refuse".into();
    let altered = tempfile::tempdir()?;
    let mut office = office;
    office.store = Store::open(altered.path())?;
    for row in rows {
        office.store.append(row)?;
    }
    assert!(office.gateway_validate().is_err());
    Ok(())
}

#[test]
fn transport_sends_the_reserved_bytes_once_on_the_private_socket() -> Result<()> {
    use crate::gateway::Gateway;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        sync::Arc,
        time::Duration,
    };
    use zeroize::Zeroizing;

    let dir = tempfile::Builder::new()
        .prefix("gateway-")
        .tempdir_in("/tmp")?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("dispatch.sock");
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let core = Arc::new(signed(dir.path())?);
    let secret = "fixture-supplier-credential";
    let gateway = Gateway::new(
        Arc::clone(&core),
        "http://127.0.0.1:59599",
        "lab",
        Zeroizing::new(secret.to_owned()),
        &socket,
    )?;
    let key = jcs::sha256(b"fixture-operation");
    let draft = proposal(Some(&key));
    assert_eq!(gateway.scopes()["draft"]["scope"], draft["scope"]);
    gateway.check(&draft)?;
    let mut invalid = draft.clone();
    invalid["body"]["publish"] = json!(true);
    invalid["body_sha256"] = jcs::hash(&invalid["body"])?.into();
    assert!(gateway.check(&invalid).is_err());

    approve(&core, &parameters(&draft))?;
    let seq = approve(&core, &draft)?;
    let bytes = jcs::encode(&draft["body"])?;
    let mut altered = bytes.clone();
    altered.push(b' ');
    assert!(gateway.request(seq, MANAGER, Some(altered)).is_err());
    assert!(gateway.request(seq, MANAGER, None).is_err());
    assert!(
        gateway
            .request(seq, &"b".repeat(64), Some(bytes.clone()))
            .is_err()
    );
    assert!(gateway.request(seq, MANAGER, Some(vec![0; 4097])).is_err());

    // Only the transport fixture can emit a receipt, never the caller.
    let answer = jcs::text(&receipt(&draft))?;
    let expected = bytes.clone();
    let receive = thread::spawn(move || -> Result<()> {
        listener.set_nonblocking(true)?;
        let start = std::time::Instant::now();
        let mut client = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(30) =>
                {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e.into()),
            }
        };
        client.set_nonblocking(false)?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut input = BufReader::new(&client);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            ensure!(input.read_line(&mut head)? > 0 && head.len() < 4096);
        }
        assert!(head.starts_with("POST /draft HTTP/1.1\r\n"));
        let lower = head.to_ascii_lowercase();
        assert!(lower.contains("host: office-dispatch.invalid\r\n"));
        assert!(lower.contains(&format!("idempotency-key: {key}\r\n")));
        assert!(!lower.contains("authorization:"));
        assert!(!head.contains(MANAGER) && !head.contains(secret));
        let mut sent = vec![0; expected.len()];
        input.read_exact(&mut sent)?;
        assert_eq!(sent, expected);
        write!(
            client,
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            answer.len(),
            answer
        )?;
        Ok(())
    });
    let (status, response) = gateway.request(seq, MANAGER, Some(bytes.clone()))?;
    receive.join().unwrap()?;
    assert_eq!(status, 200);
    assert_eq!(response["result"], receipt(&draft));
    assert!(gateway.request(seq, MANAGER, Some(bytes)).is_err());
    assert!(gateway.outstanding()?.is_empty());
    Ok(())
}

#[test]
fn failed_withdrawal_checkpoint_withholds_an_existing_reservation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let draft = proposal(Some(&jcs::sha256(b"checkpoint outage")));
    approve(&office, &parameters(&draft))?;
    let grant = approve(&office, &draft)?;
    let reservation = reserve(&office, grant, &draft)?;
    let intent = reservation.seq();

    // The withdrawal request is signed. The answer cannot reach its witness.
    // The grant still looks current in memory. That view must no longer be used.
    let head = dir.path().join("data.checkpoint/head.json");
    let saved = dir.path().join("head-before-withdrawal");
    {
        let _writer = office.lock.lock().unwrap();
        let revoke = decision_intent(
            &office,
            json!({
                "proposal":{"kind":REVOKE,"authorization_seq":grant}
            }),
        )?;
        fs::rename(&head, &saved)?;
        fs::create_dir(&head)?;
        assert!(decision_result(&office, revoke, "authorize").is_err());
    }
    assert!(!office.store.healthy());
    assert!(office.gateway_validate().is_err());
    assert!(matches!(
        reservation.dispatch(|_| panic!("used stale grant after failed checkpoint")),
        Outcome::Withheld
    ));
    drop(office);

    // Restart sees the withdrawal request and no decision. The old
    // write remains spent. Only an independent receipt lookup is possible.
    fs::remove_dir(&head)?;
    fs::rename(saved, head)?;
    let recovered = signed(dir.path())?;
    let boot = recovered.gateway_validate()?;
    let rows = recovered.store.checked_all()?;
    assert_eq!(
        rows[boot - 2]["input"]["request"]["context"]["proposal"]["authorization_seq"],
        grant
    );
    assert!(recovered.gateway_current(intent).is_err());
    assert_eq!(
        recovered.gateway_outstanding(str(&draft["scope_sha256"]), boot)?,
        vec![intent]
    );
    assert!(reserve(&recovered, grant, &draft).is_err());
    Ok(())
}

#[test]
fn manager_tool_records_cannot_create_a_reservation_or_receipt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let office = signed(dir.path())?;
    let append = |fields| {
        office.record(entry::build(
            office.store.len(),
            office.store.last().unwrap()["entry_sha256"].clone(),
            &office.service,
            fields,
        ))
    };
    let request = json!({
        "kind":"intent","role":"manager","operation":"create","system":"gateway",
        "action":"manager tool: gateway_draft","outcome":"pending"
    });
    let seq = office.store.len();
    for (field, value) in [
        ("action", REQUEST),
        ("action", RECEIPT),
        ("role", "service"),
    ] {
        let mut forged = request.clone();
        forged[field] = value.into();
        assert!(append(forged).is_err());
    }
    assert_eq!(office.store.len(), seq);
    append(request)?;
    let response = json!({
        "kind":"result","role":"manager","operation":"create","system":"gateway",
        "action":"manager tool: gateway_draft","outcome":"unknown","refers_to":completes(seq)
    });
    // Changing the system label does not grant the reserved action names.
    for action in [REQUEST, RECEIPT] {
        let mut forged = response.clone();
        forged["system"] = "external".into();
        forged["action"] = action.into();
        assert!(append(forged).is_err());
    }
    append(response)?;
    let boot = office.gateway_validate()?;
    assert_eq!(boot, seq + 2);
    let draft = proposal(Some(&jcs::sha256(b"manager tool test")));
    assert!(office.gateway_pending(seq, &draft["scope"], boot).is_err());
    assert!(
        office
            .gateway_outstanding(str(&draft["scope_sha256"]), boot)?
            .is_empty()
    );
    Ok(())
}
