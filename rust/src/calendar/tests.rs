use super::*;

fn day(d: &str) -> NaiveDate {
    d.parse().unwrap()
}

fn item() -> Value {
    json!({"id":"spirit-renewal","entity":"spirit","title":"Supplier renewal",
        "owner":"manager","due":"2027-01-31","source":"Mock supplier schedule","proof":"Supplier receipt"})
}

fn claim() -> Value {
    json!({"id":"spirit-renewal","due":"2027-01-31","summary":"Renewed subscription","evidence":"seq:0"})
}

fn receipt() -> Value {
    json!({"seq":0,"kind":"result","action":"renew subscription","outcome":"success",
        "output":{"result":{"compliance":{"entity":"spirit","id":"spirit-renewal","due":"2027-01-31",
            "proof":"Supplier receipt","receipt":"test-receipt"}}}})
}

#[test]
fn due_window_and_seed_protection() -> Result<()> {
    let seed = json!({"obligations":[item()]});
    for (now, status) in [
        ("2026-12-31", "upcoming"),
        ("2027-01-01", "due soon"),
        ("2027-01-31", "due soon"),
        ("2027-02-01", "overdue"),
    ] {
        let row = &preview(&seed, day(now))?["obligations"][0];
        assert_eq!(row["status"], status);
        assert_eq!(row["remind_on"], "2027-01-01");
    }
    let mut cal = Calendar::from_seed(&seed)?;
    assert!(
        cal.update_obligation(
            &json!({"id":"spirit-renewal","retire":true,"reason":"No longer due"}),
            day("2027-01-01")
        )
        .is_err()
    );
    assert!(cal.add_obligation(&item(), day("2027-01-01")).is_err());
    assert!(Calendar::from_seed(&json!({"obligations":[item(),item()]})).is_err());
    Ok(())
}

#[test]
fn recurrence_matches_company_log_and_proven_dates_stay_fixed() -> Result<()> {
    let today = day("2027-01-01");
    assert_eq!(shifted(day("2028-02-29"), 12)?, day("2029-03-01"));
    assert_eq!(shifted(day("2027-01-31"), 3)?, day("2027-05-01"));
    let mut cal = Calendar::default();
    cal.add_obligation(&item(), today)?;
    let update =
        json!({"id":"spirit-renewal","reason":"Vendor updated contract","repeat":"monthly"});
    cal.update_obligation(&update, today)?;
    cal.record_proof(&claim(), &[receipt()])?;
    assert!(cal.record_proof(&claim(), &[receipt()]).is_err());
    let row = &cal.list_obligations(today)?["obligations"][0];
    assert_eq!(row["next_due"], "2027-03-03");
    assert_eq!(row["changes"][0]["update"], update);
    let mut p = claim();
    p["due"] = "2027-03-03".into();
    p["evidence"] = "seq:1".into();
    let mut r = receipt();
    r["seq"] = 1.into();
    r["output"]["result"]["compliance"]["due"] = "2027-03-03".into();
    r["output"]["result"]["compliance"]["receipt"] = "second-receipt".into();
    cal.record_proof(&p, &[receipt(), r])?;
    assert_eq!(
        cal.list_obligations(today)?["obligations"][0]["next_due"],
        "2027-03-31"
    );
    assert!(
        cal.update_obligation(
            &json!({"id":"spirit-renewal","reason":"change period","due":"2027-02-01"}),
            today
        )
        .is_err()
    );
    cal.update_obligation(
        &json!({"id":"spirit-renewal","reason":"contract terminated","retire":true}),
        today,
    )?;
    assert_eq!(
        cal.list_obligations(today)?["obligations"][0]["status"],
        "retired"
    );
    Ok(())
}

#[test]
fn a_succeeded_transaction_is_not_proof_of_unrelated_work() -> Result<()> {
    let today = day("2027-02-01");
    let mut cal = Calendar::default();
    cal.add_obligation(&item(), today)?;
    for field in ["entity", "id", "due", "proof", "receipt"] {
        let mut r = receipt();
        r["output"]["result"]["compliance"][field] = "".into();
        assert!(cal.record_proof(&claim(), &[r]).is_err());
    }
    for (k, v) in [
        ("kind", "intent"),
        ("action", "manager tool: record_proof"),
        ("outcome", "failure"),
    ] {
        let mut r = receipt();
        r[k] = v.into();
        assert!(cal.record_proof(&claim(), &[r]).is_err());
    }
    for reference in [
        "seq:999",
        "record:operator/test#4",
        &format!("tx:0x{}", "0".repeat(64)),
    ] {
        let mut c = claim();
        c["evidence"] = reference.into();
        assert!(cal.record_proof(&c, &[receipt()]).is_err());
    }
    assert_eq!(
        cal.list_obligations(today)?["obligations"][0]["status"],
        "overdue"
    );
    cal.record_proof(&claim(), &[receipt()])?;
    assert_eq!(
        cal.list_obligations(today)?["obligations"][0]["status"],
        "done"
    );
    Ok(())
}

#[test]
fn successful_log_results_rebuild_and_future_evidence_is_refused() -> Result<()> {
    let seed = json!({"obligations":[]});
    let event = |seq: u64, action: &str, payload: Value| {
        json!({
            "seq":seq,"kind":"result","outcome":"success","role":"manager",
            "action":format!("manager tool: {action}"),"time":"2026-12-29T00:00:00Z",
            "output":{"result":payload}
        })
    };
    let mut updated = item();
    updated["lead_days"] = 60.into();
    let mut log = vec![
        receipt(),
        event(1, "add_obligation", json!({"obligation":item()})),
        event(
            2,
            "update_obligation",
            json!({"obligation":updated,"reason":"Extra review time"}),
        ),
        event(3, "record_proof", json!({"proof":claim()})),
    ];
    let cal = Calendar::replay(&seed, &log)?;
    let report = cal.list_obligations(day("2027-01-02"))?;
    assert_eq!(report["obligations"][0]["status"], "done");
    assert_eq!(report["obligations"][0]["lead_days"], 60);
    log[3]["output"]["result"]["proof"]["evidence"] = "seq:4".into();
    let mut later = receipt();
    later["seq"] = 4.into();
    log.push(later);
    assert!(Calendar::replay(&seed, &log).is_err());
    log[3]["outcome"] = "failure".into();
    assert_eq!(
        Calendar::replay(&seed, &log)?.list_obligations(day("2026-12-29"))?["obligations"][0]["status"],
        "due soon"
    );
    Ok(())
}

#[test]
fn invalid_changes_leave_state_untouched() -> Result<()> {
    let today = day("2027-01-01");
    let mut cal = Calendar::default();
    for (field, v) in [
        ("entity", json!("other")),
        ("id", json!("..")),
        ("owner", json!("unknown")),
        ("title", json!("")),
        ("source", Value::Null),
        ("lead_days", json!(181)),
        ("repeat", json!("weekly")),
        ("due", json!("2031-02-01")),
        ("due", json!("2027-02-29")),
    ] {
        let mut o = item();
        o[field] = v;
        assert!(cal.add_obligation(&o, today).is_err());
    }
    cal.add_obligation(&item(), today)?;
    let before = cal.list_obligations(today)?;
    for mut patch in [
        json!({"retire":true}),
        json!({"reason":"transfer","entity":"word"}),
        json!({"reason":"check","lead_days":0}),
    ] {
        patch["id"] = "spirit-renewal".into();
        assert!(cal.update_obligation(&patch, today).is_err());
    }
    assert_eq!(before, cal.list_obligations(today)?);
    Ok(())
}

#[test]
fn unchanged_history_recalculates_status_and_rejects_gaps() -> Result<()> {
    let seed = json!({"obligations":[item()]});
    let mut evidence = receipt();
    let log = [evidence.clone()];
    let cal = Calendar::replay(&seed, &log)?;
    for date in ["2026-12-31", "2027-01-01", "2027-02-01"] {
        assert_eq!(
            cal.list_obligations(day(date))?,
            Calendar::replay(&seed, &log)?.list_obligations(day(date))?
        );
    }
    evidence["seq"] = 2.into();
    assert!(Calendar::replay(&seed, &[evidence]).is_err());
    Ok(())
}

#[test]
fn identifiers_and_evidence_are_canonical() -> Result<()> {
    assert!(valid_id("0-a"));
    assert!(valid_id(&"x".repeat(60)));
    for id in [
        "xx",
        "-abc",
        "UPPER",
        "abc_1",
        "abc.2",
        "αbc",
        &"a".repeat(61),
    ] {
        assert!(!valid_id(id));
    }
    let mut cal = Calendar::from_seed(&json!({"obligations":[item()]}))?;
    for reference in [
        "seq:00",
        "seq:+0",
        "seq:0 ",
        "tx:abc",
        "record:operator/1#0",
    ] {
        let mut proof = claim();
        proof["evidence"] = reference.into();
        assert!(cal.record_proof(&proof, &[receipt()]).is_err());
    }
    cal.record_proof(&claim(), &[receipt()])?;
    Ok(())
}

#[test]
fn claims_never_advance_or_close_the_open_occurrence() -> Result<()> {
    let today = day("2027-02-01");
    let mut cal = Calendar::from_seed(&json!({"obligations":[item()]}))?;
    let mut candidate = claim();
    let mut source = receipt();
    for ev in [
        "seq:99",
        "seq:00",
        "record:operator/bad#x",
        "tx:0xBAD",
        "invented",
    ] {
        candidate["evidence"] = ev.into();
        assert!(cal.claim(&candidate, &[source.clone()]).is_err());
    }
    candidate = claim();
    source["outcome"] = "failure".into();
    assert!(cal.claim(&candidate, &[source.clone()]).is_err());
    source["outcome"] = "success".into();
    source["action"] = "manager tool: list_obligations".into();
    assert!(cal.claim(&candidate, &[source]).is_err());
    candidate["due"] = "2027-03-03".into();
    assert!(cal.claim(&candidate, &[receipt()]).is_err());

    // Even a matching receipt is only a claim on this manager path.
    cal.claim(&claim(), &[receipt()])?;
    assert!(cal.claim(&claim(), &[receipt()]).is_err());
    candidate = claim();
    candidate["evidence"] = format!("tx:0x{}", "a".repeat(64)).into();
    cal.claim(&candidate, &[])?;
    let row = &cal.list_obligations(today)?["obligations"][0];
    assert_eq!(row["status"], "overdue");
    assert_eq!(row["next_due"], "2027-01-31");
    assert_eq!(row["proofs"], json!([]));
    assert_eq!(row["current_claims"][1]["status"], "unverified");
    Ok(())
}

#[test]
fn only_the_exact_current_intent_can_commit() -> Result<()> {
    use crate::{Core, jcs};
    let dir = tempfile::tempdir()?;
    let charter = dir.path().join("charter");
    std::fs::write(&charter, "sample")?;
    let mut core = Core::fixture(&dir.path().join("office"), charter)?;
    assert!(core.calendar_tool("").is_err());
    core.service["compliance"] = true.into();
    let request = json!({"charter":{"sha256":jcs::sha256(b"sample")},"request":{"context":{
        "proposal":{"kind":"operating_parameters","tools":{"add_obligation":{}}}}}});
    let grant = || -> Result<()> {
        let proposal=core.append_locked(json!({"kind":"intent","role":"director","operation":"decide",
            "action":"Director call","outcome":"pending","input":request,"reference":jcs::hash(&request)?}))?;
        core.append_locked(
            json!({"kind":"result","role":"director","operation":"decide","action":"Director call",
            "outcome":"success","refers_to":{"seq":proposal["seq"],"relation":"completes"},
            "output":{"content":"DECISION: authorize"}}),
        )?;
        Ok(())
    };
    grant()?;
    let task = json!({"operating_parameters":{"seq":2,"in_force":true},"manager_id":"fixture"});
    core.append_locked(
        json!({"kind":"intent","role":"manager","operation":"run","action":"manager task",
        "outcome":"pending","input":task,"reference":jcs::hash(&task)?}),
    )?;
    let mut args = item();
    args["due"] = chrono::Utc::now().date_naive().to_string().into();
    let input = json!({"task_seq":3,"parameters_seq":2,"tool":"add_obligation","arguments_text":jcs::text(&args)?});
    let intent=core.append_locked(json!({"kind":"intent","role":"manager","operation":"create","system":"compliance calendar",
        "action":"manager tool: add_obligation","outcome":"pending","input":input,"reference":jcs::hash(&input)?}))?;
    let hash = str(&intent["entry_sha256"]);
    let output = core.calendar_tool(hash)?;
    let result = json!({"kind":"result","role":"manager","operation":"create","system":"compliance calendar",
        "action":"manager tool: add_obligation","outcome":"success","refers_to":{"seq":intent["seq"],"relation":"completes"},
        "output":{"result":output}});
    let submit = |fields: Value| {
        core.record(entry::build(
            core.store.len(),
            core.store.last().unwrap()["entry_sha256"].clone(),
            &core.service,
            fields,
        ))
    };
    let mut changed = result.clone();
    changed["output"]["result"]["obligation"]["title"] = "Changed before commit".into();
    assert!(submit(changed).is_err());
    let mut legacy = result.clone();
    legacy["action"] = "manager tool: record_proof".into();
    assert!(submit(legacy).is_err());
    assert_eq!(core.store.len(), 5);
    // Reissue byte-for-byte identical parameters. Even when rebased onto
    // the new head, the old intent and its exact preview are now stale.
    grant()?;
    assert!(core.calendar_tool(hash).is_err());
    assert!(submit(result).is_err());
    assert_eq!(core.store.len(), 7);
    Ok(())
}

#[test]
fn revising_an_occurrence_separates_earlier_claims_even_after_reversion() -> Result<()> {
    let today = day("2027-01-01");
    for (field, revision) in [("due", "2027-02-10"), ("proof", "Signed renewal receipt")] {
        let mut cal = Calendar::default();
        cal.add_obligation(&item(), today)?;
        cal.claim(&claim(), &[receipt()])?;
        let list = |cal: &mut Calendar| -> Result<Value> {
            Ok(cal.evaluate("list_obligations", &json!({}), &[], today)?["obligations"][0].clone())
        };
        let mut patch =
            json!({"id":"spirit-renewal","reason":"Receive reminders sooner","lead_days":45});
        cal.update_obligation(&patch, today)?;
        assert_eq!(list(&mut cal)?["current_claim_count"], 1);
        patch = json!({"id":"spirit-renewal","reason":"Correct the schedule",(field):revision});
        for value in [json!(revision), item()[field].clone()] {
            patch[field] = value;
            cal.update_obligation(&patch, today)?;
            let row = list(&mut cal)?;
            assert_eq!(row["earlier_claim_count"], 1);
            assert_eq!(row["current_claim_count"], 0);
            assert!(row.get("latest_current_claim").is_none());
        }
        let full = &cal.list_obligations(today)?["obligations"][0];
        assert_eq!(full["current_claims"], json!([]));
        assert_eq!(full["earlier_claims"][0]["claim"], claim());
        assert_eq!(full["earlier_claims"][0]["proof_required"], item()["proof"]);
        assert_eq!(full["changes"][1]["update"][field], revision);
        assert_eq!(full["changes"][2]["update"][field], item()[field]);
    }
    Ok(())
}
