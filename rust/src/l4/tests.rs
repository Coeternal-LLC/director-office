use super::*;
use crate::mandate::{Book, Purchase};
use office::{Actor, Challenge, Choice, Evidence, INVENTORY, Packet, Status::*};
use redline::{Change::*, Party::*, Restrictions};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Only these opt-in tests may launch the pinned evaluator.
fn pinned(program: &str) -> Result<Evaluation> {
    let bin: PathBuf = std::env::var_os("L4_BIN").context("set L4_BIN")?.into();
    let dir = tempfile::tempdir()?;
    let bin = bin.canonicalize().context("missing L4 executable")?;
    ensure!(
        jcs::sha256(&fs::read(&bin)?) == PIN,
        "unexpected L4 executable"
    );
    fs::write(dir.path().join("trial.l4"), program)?;
    let output = tempfile::tempfile()?;
    let mut child = Command::new(bin)
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .args(["run", "trial.l4", "--json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success());
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("L4 timeout");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    use std::os::unix::fs::FileExt;
    let len = output.metadata()?.len();
    ensure!(len <= 65536);
    let mut bytes = vec![0; len as usize];
    output.read_exact_at(&mut bytes, 0)?;
    Ok(Evaluation {
        executable_sha256: PIN.into(),
        program_sha256: jcs::sha256(program.as_bytes()),
        report: bytes,
    })
}

fn established(id: &str) -> Evidence {
    Evidence {
        applicable_rule: Verified,
        power: Verified,
        separate_power: Verified,
        eligibility: Verified,
        combined_access: Verified,
        conditions: Verified,
        restrictions: Verified,
        after_handover: Some(true),
        choice: None,
        specific: office::requirements(id)
            .unwrap()
            .map(|k| (k.to_string(), Verified))
            .collect(),
    }
}

#[test]
#[ignore = "pinned L4"]
fn capability_routes() -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    for row in INVENTORY.lines() {
        let mut parts = row.split('\t');
        let id = parts.next().unwrap();
        let group = parts.next().unwrap();
        assert!(ids.insert(id));
        let r = Evidence {
            separate_power: Missing,
            ..established(id)
        }
        .review(&pinned, id)?;
        assert_eq!(
            r.may_continue,
            matches!(group, "named" | "commercial"),
            "{id}"
        );
        assert_eq!(
            r.power_missing,
            matches!(group, "separate" | "independent"),
            "{id}"
        );
        assert_eq!(r.rule_open, group == "open");
        assert_eq!(r.charter_bar, group == "fixed");
        let mut incomplete = established(id);
        assert!(incomplete.specific.pop_first().is_some());
        let held = incomplete.review(&pinned, id)?;
        assert!(held.evidence_missing && !held.may_continue, "{id}");
    }
    assert_eq!(ids.len(), 79);
    assert!(established("3.2").review(&pinned, "unknown").is_err());
    assert!(!Evidence::default().review(&pinned, "9.1")?.may_continue);
    Ok(())
}

#[test]
#[ignore = "pinned L4"]
fn receipt_alone_never_decides_effect() -> Result<()> {
    use office::later_effect;
    let fixture: Value =
        serde_json::from_slice(include_bytes!("fixtures/institutional_effects.json"))?;
    let receipts = fixture["receipts"].as_object().unwrap();
    assert_eq!(receipts.len(), 6);
    for (id, receipt) in receipts {
        assert_eq!(later_effect(&pinned, receipt, false)?, "open");
        assert_eq!(
            later_effect(&pinned, receipt, true)?,
            fixture["later_reviews"][id]["effect"]["status"]
        );
    }
    Ok(())
}

#[test]
#[ignore = "pinned L4"]
fn procedure_evidence_is_independent() -> Result<()> {
    use office::PROCEDURES;
    for row in PROCEDURES.lines() {
        let id = row.split('\t').next().unwrap();
        let mut evidence = established(id);
        assert!(evidence.review(&pinned, id)?.may_continue);
        evidence.specific.pop_first();
        let held = evidence.review(&pinned, id)?;
        assert!(held.evidence_missing && !held.may_continue);
    }
    let mut release = established("9.2");
    release.specific.insert("independent-tests".into(), Failed);
    let failed = release.review(&pinned, "9.2")?;
    assert!(failed.failed_check && !failed.may_continue && !failed.charter_bar);
    let mut grant = established("9.1");
    grant
        .specific
        .insert("protected-controls".into(), Contradicted);
    assert!(grant.review(&pinned, "9.1")?.charter_bar);
    Ok(())
}

#[test]
#[ignore = "pinned L4"]
fn discretion_cannot_repair_missing_power() -> Result<()> {
    let mut facts = established("6.6");
    facts.choice = Some(Choice {
        actor: Actor::Manager,
        selected: "routine renewal".into(),
        alternative: "new vendor commitment".into(),
        reason: "same service and terms".into(),
        proceed: true,
    });
    let open = facts.review(&pinned, "6.6")?;
    assert!(open.interpretation_open && open.may_continue && !open.declined);
    facts.power = Missing;
    let held = facts.review(&pinned, "6.6")?;
    assert!(held.power_missing && !held.may_continue);
    facts.power = Verified;
    facts.choice.as_mut().unwrap().proceed = false;
    let declined = facts.review(&pinned, "6.6")?;
    assert!(declined.interpretation_open && declined.declined && !declined.charter_bar);
    Ok(())
}

#[test]
#[ignore = "pinned L4"]
fn all_supplier_answers() -> Result<()> {
    let comparison = jcs::decode(include_bytes!("fixtures/comparison.json"))?;
    let frames = jcs::decode(include_bytes!("fixtures/rehearsal.json"))?;
    let reading = include_bytes!("fixtures/supplier.english");
    let report = supplier::replay(&pinned, &comparison, &frames, reading)?;
    let cases = comparison["cases"].as_object().unwrap();
    assert_eq!(cases.len(), 12);
    for (id, case) in cases {
        assert_eq!(report["cases"][id]["findings"], case["charter"], "{id}");
    }
    Ok(())
}

#[test]
#[ignore = "pinned L4"]
fn redline_reservation_and_bank_are_independent() -> Result<()> {
    let book = Book::fixture();
    let p = Purchase::fixture("purchase-1", 6000);
    assert!(supplier::can_reserve(&pinned, &book, &p)?);
    book.reserve(&p)?;
    assert!(supplier::can_reserve(&pinned, &book, &p).is_err());
    let mut r = Restrictions::default();
    let impact = |limits: &Restrictions| {
        supplier::assess(&pinned, &book, &p, None, &Default::default(), limits)
    };
    assert_eq!(impact(&r)?["findings"], json!(["need-receipt"]));
    assert!(r.change(&pinned, Supplier, Propose).is_err());
    assert!(r.change(&pinned, Manager, Adopt).is_err());
    r.change(&pinned, Manager, Propose)?;
    let preview = r.impact(&pinned, Assistant, 6000)?;
    assert!(preview.affected && !preview.barred);
    r.change(&pinned, Manager, Adopt)?;
    assert!(r.impact(&pinned, Assistant, 6000)?.barred);
    assert!(!r.impact(&pinned, Assistant, 5000)?.barred);
    assert!(!r.impact(&pinned, Supplier, 6000)?.barred);
    assert!(!r.impact(&pinned, Director, 6000)?.barred);
    assert!(r.change(&pinned, Director, Revoke).is_err());
    assert_eq!(impact(&r)?["impact"]["barred"], true);
    r.change(&pinned, Director, Propose)?;
    r.change(&pinned, Director, Adopt)?;
    r.change(&pinned, Manager, Revoke)?;
    assert!(r.impact(&pinned, Director, 6000)?.barred);
    assert!(!r.impact(&pinned, Assistant, 6000)?.barred);
    assert_eq!(book.report()?["reserved_cents"], 6000);
    assert!(supplier::identity(&pinned, true)?.contains("guarantee-excluded"));
    // Stipulate an independently accepted obligation and a later withdrawal.
    book.accept(&p)?;
    let view = json!({"claims":{"purchase-1":{"payee":"vendor.test","cents":6000,"status":"withdrawn"}},
        "history":[{"id":"purchase-1","status":"reserved"},{"id":"purchase-1","status":"withdrawn"}],
        "payment_notice":{"action":"withdraw"}});
    let outcome = supplier::payment(&pinned, &book, &view, &p)?;
    assert_eq!(
        outcome["findings"],
        json!(["known-violation", "stop-queued", "unpaid-claim"])
    );
    assert_eq!(outcome["can_submit"], false);
    assert_eq!(book.report()?["outstanding_cents"], 6000);
    Ok(())
}

#[test]
fn failed_evaluator_and_changed_intent_head_or_edition_are_separate() -> Result<()> {
    let intent = json!({"kind":"intent","input":{"amount":6000}});
    let changed = json!({"kind":"intent","input":{"amount":7000}});
    let edition = b"charter";
    let packet = || Packet {
        binding: Challenge::new(&intent, None, edition).unwrap(),
        capability: "3.2".into(),
        evidence: established("3.2"),
    };
    let evaluate = |_: &str| -> Result<Evaluation> { anyhow::bail!("unavailable") };
    let (proceed, record) = office::check(&evaluate, &intent, None, edition, Some(packet()))?;
    assert!(!proceed);
    assert_eq!(record["stop"], "L4 verification failed");
    for (act, head, charter) in [
        (&changed, None, &edition[..]),
        (&intent, Some("new".into()), &edition[..]),
        (&intent, None, &b"revised"[..]),
    ] {
        let (proceed, record) = office::check(&evaluate, act, head, charter, Some(packet()))?;
        assert!(!proceed);
        assert_eq!(record["matched"], false);
    }
    Ok(())
}

#[test]
fn outputs_must_match_the_program_and_executable() {
    let program = "#EVAL TRUE";
    let result = |exe: &str, input: &str| {
        run(
            &|_| {
                Ok(Evaluation {
                    executable_sha256: exe.into(),
                    program_sha256: jcs::sha256(input.as_bytes()),
                    report: serde_json::to_vec(&json!({"ok":true,"file":"trial.l4",
           "results":[{"kind":"value","range":"trial.l4:1:1-11","value":"TRUE"}]}))?,
                })
            },
            program,
        )
    };
    assert!(result(PIN, "#EVAL FALSE").is_err());
    assert!(result("other", program).is_err());
    assert!(result(PIN, program).is_ok());
}
