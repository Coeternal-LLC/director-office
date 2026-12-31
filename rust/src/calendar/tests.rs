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
