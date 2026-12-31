use super::*;

const ONE: &str = "purchase-1";
const TWO: &str = "purchase-2";
const VENDOR: &str = "vendor.test";

fn queued() -> Result<Simulation> {
    let mut sim = Simulation::new()?;
    sim.record_invoice(ONE, VENDOR, 6_000)?;
    sim.queue(ONE)?;
    Ok(sim)
}

#[test]
fn roadmap_with_two_distinct_invoices() -> Result<()> {
    let result = demo()?;
    assert_eq!(result["settled_cents"], 6_000);
    assert_eq!(result["outstanding_cents"], 3_000);
    assert_eq!(result["bank_debits"], 1);
    assert_eq!(result["designation_active"], false);
    assert_eq!(
        result["history"],
        json!([
            {"id":ONE,"status":"due","cents":6000,"at":2},
            {"id":ONE,"status":"reserved","cents":6000,"at":2},
            {"id":ONE,"status":"submitted","cents":6000,"at":3},
            {"id":ONE,"status":"unresolved","cents":6000,"at":3},
            {"id":ONE,"status":"settled","cents":6000,"at":4},
            {"id":TWO,"status":"due","cents":3000,"at":4},
            {"id":TWO,"status":"reserved","cents":3000,"at":4},
            {"id":TWO,"status":"withdrawn","cents":3000,"at":5},
        ])
    );
    let other = demo_with_invoices("a", "b", VENDOR, 2_000, 8_000)?;
    assert_eq!(other["instruction_id"], "a");
    assert_eq!(other["queued_id"], "b");
    assert_eq!(other["outstanding_cents"], 8_000);
    assert_eq!(other["settled_cents"], 2_000);
    assert!(demo_with_invoices("a", "b", "other.test", 6_000, 3_000).is_err());
    Ok(())
}

#[test]
fn direction_or_issued_message_alone_cannot_release() -> Result<()> {
    let mut sim = Simulation::new()?;
    sim.record_invoice(ONE, VENDOR, 300)?;
    assert!(sim.submit(ONE, false).is_err());
    let mut book = sim.read()?;
    let keys = sim.issuer.keys();
    let invoice = book.claims[ONE].invoice.clone();
    let message = sim.issuer.message(invoice, sim.now)?;
    book.designation.member_decision.clear();
    assert!(book.queue(&keys, message.clone(), sim.now).is_err());
    book = sim.read()?;
    book.designation.terms.limit_cents += 1;
    assert!(book.queue(&keys, message.clone(), sim.now).is_err());
    book = sim.read()?;
    book.designation.received_at = sim.now + 1;
    assert!(book.queue(&keys, message.clone(), sim.now + 1).is_err());
    book = sim.read()?;
    book.direction.spirit_signature.clear();
    assert!(book.queue(&keys, message, sim.now).is_err());
    assert!(sim.bank()?.is_empty());
    Ok(())
}

#[test]
fn changing_terms_and_resigning_still_requires_an_invoice_match() -> Result<()> {
    let sim = queued()?;
    let mut book = sim.read()?;
    let keys = sim.issuer.keys();
    let mut changed = book.claims[ONE].message.clone().unwrap();
    changed.instruction.invoice.cents += 1;
    assert!(book.check(&keys, &changed, sim.now).is_err());
    for field in [
        "payee",
        "currency",
        "principal",
        "destination",
        "amount",
        "version",
    ] {
        let mut i = book.claims[ONE].message.clone().unwrap().instruction;
        match field {
            "payee" => i.invoice.payee = "other.test".into(),
            "currency" => i.invoice.currency = "CAD".into(),
            "principal" => i.invoice.principal = "Creator".into(),
            "destination" => i.invoice.destination = "test:redirected".into(),
            "amount" => i.invoice.cents -= 1,
            "version" => i.version += 1,
            _ => unreachable!(),
        }
        let changed = sim.issuer.sign_message(i)?;
        assert!(book.check(&keys, &changed, sim.now).is_err(), "{field}");
    }
    book.claims.get_mut(ONE).unwrap().invoice.cents = 100;
    assert!(book.submit(&keys, ONE, sim.now).is_err());
    Ok(())
}

#[test]
fn recheck_all_mutable_facts_before_release() -> Result<()> {
    let mut sim = queued()?;
    for change in [
        "hold",
        "revoked",
        "suspended",
        "halt",
        "disputed",
        "missing",
        "conflict",
    ] {
        let mut book = sim.read()?;
        let c = &mut book.controls;
        match change {
            "hold" => c.held_cents = 4_001,
            "revoked" => c.revoked_cents = 4_001,
            "suspended" => c.verified_eligible = false,
            "halt" => c.halt_or_compromise = true,
            "disputed" => c.disputed.push(ONE.to_owned()),
            "missing" => c.related_party.clear(),
            "conflict" => {
                c.related_party.insert(VENDOR.to_owned(), true);
            }
            _ => unreachable!(),
        }
        assert!(
            book.submit(&sim.issuer.keys(), ONE, sim.now).is_err(),
            "{change}"
        );
    }
    sim.advance_to(100)?;
    assert!(sim.submit(ONE, false).is_err());
    assert!(sim.advance_to(99).is_err());
    assert!(sim.bank()?.is_empty());
    Ok(())
}

#[test]
fn related_party_requires_separate_approval_of_exact_claim() -> Result<()> {
    let mut sim = Simulation::for_payee("affiliate.test", true)?;
    sim.record_invoice(ONE, "affiliate.test", 500)?;
    assert!(sim.queue(ONE).is_err());
    for (disinterested, cents) in [(false, 500), (true, 450), (true, 500)] {
        let mut book = sim.read()?;
        let mut disclosed_claim = book.claims[ONE].invoice.clone();
        disclosed_claim.cents = cents;
        let consent = sim.issuer.deliver(
            ConflictApproval {
                disclosed_claim,
                disinterested,
            },
            sim.now,
        )?;
        book.approvals.insert(ONE.into(), consent);
        sim.save(&book)?;
        assert_eq!(sim.queue(ONE).is_ok(), disinterested && cents == 500);
    }
    assert!(sim.submit(ONE, false)?);
    Ok(())
}

#[test]
fn current_limit_counts_reservations_unknown_and_settled_once() -> Result<()> {
    let mut sim = queued()?;
    sim.record_invoice(TWO, VENDOR, 4_000)?;
    sim.record_invoice("three", VENDOR, 1)?;
    sim.queue(TWO)?;
    assert!(sim.queue("three").is_err());
    assert!(!sim.submit(ONE, true)?);
    assert!(sim.queue("three").is_err());
    sim.reconcile(ONE)?;
    assert!(sim.queue("three").is_err());
    assert!(sim.submit(TWO, false)?);
    assert_eq!(sim.bank()?.len(), 2);
    Ok(())
}

#[test]
fn prevent_replay_across_invoices_and_reconciliation_states() -> Result<()> {
    let mut sim = queued()?;
    assert!(sim.record_invoice(ONE, VENDOR, 6_000).is_err());
    assert!(sim.queue(ONE).is_err());
    sim.record_invoice(TWO, VENDOR, 3_000)?;
    let mut book = sim.read()?;
    let mut i = book.claims[ONE].message.clone().unwrap().instruction;
    i.invoice = book.claims[TWO].invoice.clone();
    assert!(
        book.queue(&sim.issuer.keys(), sim.issuer.sign_message(i)?, sim.now)
            .is_err()
    );
    assert!(!sim.submit(ONE, true)?);
    assert!(sim.queue(ONE).is_err());
    assert!(sim.submit(ONE, false).is_err());
    sim.reconcile(ONE)?;
    assert!(sim.reconcile(ONE).is_err());
    assert!(sim.submit(ONE, false).is_err());
    assert_eq!(sim.bank()?.len(), 1);
    Ok(())
}

#[test]
fn reconcile_after_withdrawal_even_if_receipt_initially_missing_or_wrong() -> Result<()> {
    let mut sim = queued()?;
    sim.record_invoice(TWO, VENDOR, 3_000)?;
    sim.queue(TWO)?;
    assert!(!sim.submit(ONE, true)?);
    sim.withdraw()?;
    let mut book = sim.read()?;
    assert!(book.reconcile(ONE, &Bank::new(), sim.now).is_err());
    let mut bank = sim.bank()?;
    bank.get_mut(ONE).unwrap().invoice.cents = 101;
    assert!(book.reconcile(ONE, &bank, sim.now).is_err());
    assert_eq!(sim.view()?["claims"][ONE]["status"], "unresolved");
    sim.reconcile(ONE)?;
    assert!(sim.submit(TWO, false).is_err());
    assert!(sim.queue(TWO).is_err());
    let view = sim.view()?;
    assert_eq!(view["claims"][ONE]["status"], "settled");
    assert_eq!(view["claims"][TWO]["status"], "withdrawn");
    assert_eq!(view["claims"][TWO]["cents"], 3000);
    assert_eq!(view["bank_debits"], 1);
    Ok(())
}

#[test]
fn fresh_process_recovers_without_payment_credentials() -> Result<()> {
    // This branch runs under a new test process, with no issuer keys or
    // previous in-memory state. It can only inspect and reconcile test data.
    const CHILD: &str = "COETERNAL_TEST_TRUST_RECEIPT_REPLAY";
    if std::env::var_os(CHILD).is_some() {
        let mut book: Trustee = serde_json::from_slice(&fs::read("trust.json")?)?;
        let bank: Bank = serde_json::from_slice(&fs::read("bank.json")?)?;
        assert!(book.claims[ONE].status == Status::Unresolved);
        assert_eq!(bank.len(), 1);
        book.reconcile(ONE, &bank, 4)?;
        assert!(book.claims[ONE].status == Status::Settled);
        assert_eq!(
            book.claims[ONE].settlement_ref.as_deref(),
            Some("simulated-bank-1")
        );
        assert!(book.reconcile(ONE, &bank, 4).is_err());
        println!("replayed test receipt once");
        return Ok(());
    }

    let mut sim = queued()?;
    assert!(!sim.submit(ONE, true)?);
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "trust::tests::fresh_process_recovers_without_payment_credentials",
            "--nocapture",
        ])
        .current_dir(sim.directory())
        .env_clear()
        .env(CHILD, "1")
        .output()?;
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("replayed test receipt once"),
        "receipt replay failed: {output:?}"
    );
    Ok(())
}

#[test]
fn crash_between_intent_and_bank_outcome_keeps_the_claim_unresolved() -> Result<()> {
    let mut sim = queued()?;
    let mut book = sim.read()?;
    book.submit(&sim.issuer.keys(), ONE, sim.now)?;
    sim.save(&book)?;
    drop(book);
    assert!(sim.reconcile(ONE).is_err());
    assert!(sim.submit(ONE, false).is_err());
    sim.withdraw()?;
    assert_eq!(sim.view()?["claims"][ONE]["status"], "submitted");
    assert!(sim.bank()?.is_empty());
    Ok(())
}

#[test]
fn equal_invoices_require_distinct_settlement_references() -> Result<()> {
    let mut sim = Simulation::new()?;
    for id in [ONE, TWO] {
        sim.record_invoice(id, VENDOR, 250)?;
        sim.queue(id)?;
        assert!(!sim.submit(id, true)?);
    }
    sim.reconcile(ONE)?;
    let mut bank = sim.bank()?;
    bank.get_mut(TWO).unwrap().reference = bank[ONE].reference.clone();
    let mut book = sim.read()?;
    assert!(book.reconcile(TWO, &bank, sim.now).is_err());
    sim.reconcile(TWO)?;
    let view = sim.view()?;
    assert_eq!(view["bank_debits"], 2);
    assert_ne!(
        view["claims"][ONE]["settlement_ref"],
        view["claims"][TWO]["settlement_ref"]
    );
    Ok(())
}
