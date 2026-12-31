use super::*;

#[test]
fn scenarios_include_only_the_expected_receipt() -> Result<()> {
    let report = demo()?;
    for (name, case) in report.as_object().unwrap() {
        assert_eq!(case["instruction_id"], "purchase-1");
        assert_eq!(case["principal"], "Spirit");
        assert_eq!(case["recipient"], "vendor.test");
        assert_eq!(case["fee_cents"], 0);
        assert_eq!(case["access_removed"], true);
        assert_eq!(case["signed_writings"], 2);
        assert_eq!(case["unfinished"], name != "success");
        assert_eq!(case["receipt"].is_null(), name != "success");
        assert!(!case.to_string().contains("ssh-ed25519"));
    }
    assert_eq!(report["success"]["receipt"], RECEIPT);
    assert_eq!(report["guarantee"]["state"], "stopped");
    assert_eq!(report["uncertain"]["state"], "uncertain");
    Ok(())
}

#[test]
fn no_delegation_or_payment_through_the_identity_queue() -> Result<()> {
    let mut q = DemoQueue::new();
    let before = q.view();
    assert!(q.action("complete").is_err());
    assert_eq!(q.view(), before);
    q.action("accept")?;
    for action in [
        "accept",
        "advance",
        "trust_payment",
        "invoice_approval",
        "delegate",
        "vendor_assent",
    ] {
        assert!(q.action(action).is_err());
    }
    q.action("revoke")?;
    assert!(q.action("complete").is_err());
    q.action("reset")?;
    assert_eq!(q.view(), before);
    Ok(())
}

#[test]
fn reassignment_needs_fresh_company_authorization() -> Result<()> {
    let (mut q, company) = DemoQueue::setup(Principal::Spirit, Assignment::Identity)?;
    let mut replacement = q.queue.orders[ID].order.clone();
    replacement.id = "order-2".into();
    replacement.step.performer = "Taylor (simulated replacement)".into();
    assert!(q.queue.draft(replacement.clone()).is_err());
    q.action("decline")?;
    q.queue.draft(replacement)?;
    let work = &q.queue.orders["order-2"];
    assert_eq!(work.state, State::Draft);
    let self_approval = proof(&q.word, work, "authorize", q.now)?;
    assert!(q.queue.authorize("order-2", self_approval).is_err());
    assert_eq!(q.queue.orders["order-2"].state, State::Draft);
    let fresh = proof(&company, &q.queue.orders["order-2"], "authorize", q.now)?;
    q.queue.authorize("order-2", fresh)?;
    let acceptance = proof(&q.word, &q.queue.orders["order-2"], "accept", q.now)?;
    q.queue.respond("order-2", true, acceptance)?;
    assert_eq!(q.queue.orders[ID].state, State::Declined);
    assert_eq!(q.queue.orders["order-2"].state, State::Accepted);
    Ok(())
}

#[test]
fn appointment_requires_both_signatures_and_effective_time() -> Result<()> {
    let q = DemoQueue::new();
    let mut a = q.queue.agreement;
    let company = fixture_key();
    a.company = company.public_key().clone();
    let digest = jcs::hash(&json!(&a))?;
    let signature = sign(&company, &digest)?;
    let other = sign(&q.word, &digest)?;
    assert!(Queue::open(a.clone(), signature.clone(), signature.clone(), q.now).is_err());
    assert!(
        Queue::open(
            a.clone(),
            signature.clone(),
            other.clone(),
            q.now - Duration::seconds(1)
        )
        .is_err()
    );
    a.max_fee_cents += 1;
    assert!(Queue::open(a, signature, other, q.now).is_err());
    Ok(())
}

#[test]
fn separate_appointments_and_immutable_written_terms() -> Result<()> {
    let mut spirit = DemoQueue::new();
    let mut creator = DemoQueue::fixture(Principal::Creator)?;
    assert_ne!(spirit.view()["capacity"], creator.view()["capacity"]);
    let mut other = spirit.queue.orders[ID].order.clone();
    other.id = "order-2".into();
    other.instruction = "purchase-2".into();
    other.agreement = creator.queue.agreement.id.clone();
    assert!(creator.queue.draft(other).is_err());
    let writing = proof(
        &spirit.word,
        &spirit.queue.orders[ID],
        "decline",
        spirit.now,
    )?;
    assert!(spirit.queue.respond(ID, true, writing).is_err());
    spirit.queue.orders.get_mut(ID).unwrap().order.fee_cents = 5;
    assert!(spirit.action("accept").is_err());
    Ok(())
}

#[test]
fn check_the_actual_screen_and_live_authority_before_any_effect() -> Result<()> {
    let changes: &[fn(&mut Check)] = &[
        |c| c.observed.recipient = "other.test".into(),
        |c| c.observed.principal = Principal::Creator,
        |c| c.observed.performer = "someone else".into(),
        |c| c.observed.attached_text.push_str(" additional terms"),
        |c| c.observed.access = "account ownership".into(),
        |c| c.guarantee_requested = true,
        |c| c.clear = false,
        |c| c.order_digest.clear(),
        |c| c.channel = "browser invitation".into(),
        |c| c.at -= Duration::seconds(1),
    ];
    for change in changes {
        let mut q = DemoQueue::new();
        q.action("accept")?;
        let before = q.view();
        let mut check = q.check()?;
        change(&mut check);
        q.queue
            .attempt(ID, q.now, check, || panic!("vendor reached"))?;
        assert_eq!(q.view()["state"], "stopped");
        assert_eq!(q.view()["deadline"], before["deadline"]);
        assert!(q.action("complete").is_err());
    }
    Ok(())
}

#[test]
fn expiry_and_withdrawal_block_previously_obtained_approval() -> Result<()> {
    let mut q = DemoQueue::new();
    q.action("accept")?;
    let check = q.check()?;
    q.action("revoke")?;
    assert!(
        q.queue
            .attempt(ID, q.now, check, || panic!("vendor reached"))
            .is_err()
    );
    q.action("reset")?;
    q.action("accept")?;
    q.now = q.queue.orders[ID].order.expiry;
    q.queue
        .attempt(ID, q.now, q.check()?, || panic!("vendor reached"))?;
    assert_eq!(q.view()["state"], "stopped");
    Ok(())
}

#[test]
fn missing_receipt_must_be_reconciled_once_even_after_termination() -> Result<()> {
    let mut q = DemoQueue::new();
    q.action("accept")?;
    q.action("uncertain")?;
    let digest = q.check()?.order_digest;
    assert!(
        q.queue
            .record_receipt(ID, "another-order", RECEIPT.into())
            .is_err()
    );
    assert!(q.queue.record_receipt(ID, &digest, String::new()).is_err());
    let mut retry = q.queue.orders[ID].order.clone();
    retry.id = "retry".into();
    assert!(q.queue.draft(retry).is_err());
    let mut other = q.queue.orders[ID].order.clone();
    other.id = "second".into();
    other.instruction = "purchase-2".into();
    q.queue.draft(other)?;
    q.queue.end();
    assert_eq!(q.queue.orders["second"].state, State::Revoked);
    assert_eq!(q.queue.orders[ID].state, State::Uncertain);
    assert_eq!(q.queue.urgent_notice(ID, false)?, "simulated backup");
    q.queue.record_receipt(ID, &digest, RECEIPT.into())?;
    assert_eq!(q.view()["state"], "completed");
    assert!(q.queue.record_receipt(ID, &digest, RECEIPT.into()).is_err());
    assert!(q.action("complete").is_err());
    Ok(())
}

#[test]
fn cancellation_preserves_deadlines_accrual_and_invoice_dispute() -> Result<()> {
    let r = notice_demo()?;
    assert_eq!(r["state"], "revoked");
    assert_eq!(r["scheduled"], 3);
    assert_eq!(
        r["receipts"],
        json!(["simulated:notice:1", "simulated:notice:2"])
    );
    assert_eq!(r["urgent_route"], "simulated backup");
    assert_eq!(r["handoff_deadline"], "2026-12-31T14:00:00+00:00");
    assert_eq!(r["claimed_cents"], 300);
    assert_eq!(r["accrued_cents"], 200);
    assert_eq!(r["self_approval_refused"], true);
    assert_eq!(r["access_removed"], true);
    Ok(())
}

#[test]
fn schedule_is_finite_and_receipts_cannot_move_between_occurrences() -> Result<()> {
    for days in [0, 4] {
        assert!(DemoQueue::setup(Principal::Spirit, Assignment::DailyNotices { days }).is_err());
    }
    let (mut q, _) = DemoQueue::setup(Principal::Spirit, Assignment::DailyNotices { days: 2 })?;
    q.action("accept")?;
    let day_one = q.check()?;
    let digest = day_one.order_digest.clone();
    q.queue
        .attempt(ID, q.now, day_one, || Some("first".into()))?;
    assert_eq!(q.queue.orders[ID].accrued_cents(), 100);
    assert!(
        q.queue
            .attempt(ID, q.now, q.check()?, || panic!("early duplicate"))
            .is_err()
    );
    q.now += Duration::days(1);
    let stale = q.check()?;
    let day_two = q.check()?.order_digest;
    assert_ne!(day_two, digest);
    q.queue.attempt(ID, q.now, q.check()?, || None)?;
    assert!(
        q.queue
            .record_receipt(ID, &digest, "wrong day".into())
            .is_err()
    );
    assert!(
        q.queue
            .record_receipt(ID, &day_two, "first".into())
            .is_err()
    );
    q.queue.record_receipt(ID, &day_two, "second".into())?;
    assert_eq!(q.queue.orders[ID].state, State::Completed);
    assert_eq!(q.queue.orders[ID].accrued_cents(), 200);
    assert!(
        q.queue
            .attempt(ID, q.now, stale, || panic!("beyond last occurrence"))
            .is_err()
    );
    Ok(())
}

#[test]
fn late_evidence_does_not_revive_a_cancelled_series() -> Result<()> {
    let (mut q, company) =
        DemoQueue::setup(Principal::Spirit, Assignment::DailyNotices { days: 2 })?;
    q.action("accept")?;
    let digest = q.check()?.order_digest;
    q.queue.attempt(ID, q.now, q.check()?, || None)?;
    q.queue.orders.get_mut(ID).unwrap().withdraw();
    q.queue.record_receipt(ID, &digest, "first".into())?;
    let w = &q.queue.orders[ID];
    assert_eq!(w.state, State::Revoked);
    assert_eq!(w.accrued_cents(), 100);
    let claim = w.claim(100)?;
    assert!(q.queue.invoice(ID, 100, sign(&company, &claim)?).is_err());
    q.queue.invoice(ID, 100, sign(&q.word, &claim)?)?;
    let decision = q.queue.orders[ID].response(&Review::Approve)?;
    assert!(
        q.queue
            .review(ID, Review::Approve, sign(&q.word, &decision)?)
            .is_err()
    );
    q.queue
        .review(ID, Review::Approve, sign(&company, &decision)?)?;
    assert!(
        q.queue
            .review(ID, Review::Approve, sign(&company, &decision)?)
            .is_err()
    );
    q.now += Duration::days(1);
    assert!(
        q.queue
            .attempt(ID, q.now, q.check()?, || panic!("revived order"))
            .is_err()
    );
    Ok(())
}

#[test]
fn unmatched_invoice_cannot_be_approved_even_by_the_company() -> Result<()> {
    let (mut q, company) =
        DemoQueue::setup(Principal::Spirit, Assignment::DailyNotices { days: 1 })?;
    q.action("accept")?;
    q.queue
        .attempt(ID, q.now, q.check()?, || Some("first".into()))?;
    let claim = q.queue.orders[ID].claim(200)?;
    q.queue.invoice(ID, 200, sign(&q.word, &claim)?)?;
    let approval = q.queue.orders[ID].response(&Review::Approve)?;
    assert!(
        q.queue
            .review(ID, Review::Approve, sign(&company, &approval)?)
            .is_err()
    );
    let reason = Review::Dispute(" ".into());
    let empty = q.queue.orders[ID].response(&reason)?;
    assert!(q.queue.review(ID, reason, sign(&company, &empty)?).is_err());
    assert_eq!(q.queue.orders[ID].accrued_cents(), 100);
    Ok(())
}

#[test]
fn changing_an_ssh_comment_does_not_create_a_second_signer() -> Result<()> {
    let q = DemoQueue::new();
    let mut agreement = q.queue.agreement;
    agreement.company = agreement.word.clone();
    agreement.company.set_comment("company");
    let signature = sign(&q.word, &jcs::hash(&json!(&agreement))?)?;
    assert!(Queue::open(agreement, signature.clone(), signature, q.now).is_err());
    Ok(())
}

#[test]
fn ipc_replays_signed_order_without_assigning_work() -> Result<()> {
    let (q, company) = DemoQueue::setup(Principal::Spirit, Assignment::Identity)?;
    let a = &q.queue.agreement;
    let order = &q.queue.orders[ID];
    let sig = |key: &PrivateKey, digest: &str| -> Result<String> {
        Ok(sign(key, digest)?.to_pem(ssh_key::LineEnding::LF)?)
    };
    let digest = jcs::hash(&json!(a))?;
    let time = q.now.to_rfc3339();
    let mut args = json!({"kind":"services","history":{
        "agreement":a, "opened":time, "company_signature":sig(&company,&digest)?,
        "word_signature":sig(&q.word,&digest)?,
        "events":[
            {"at":time,"event":{"draft":order.order}},
            {"at":time,"event":{"writing":{"id":ID,"decision":"authorize","signature":sig(&company,&order.writings[0].digest)?}}},
            {"at":time,"event":{"writing":{"id":ID,"decision":"accept","signature":sig(&q.word,&order.writing("accept",q.now)?)?}}},
            {"at":time,"event":{"withdraw":ID}}
        ]
    }});
    let report = crate::mandate::inspect(args.clone())?;
    assert_eq!(report["report"]["orders"][ID]["state"], "revoked");
    args["history"]["events"][0]["event"]["draft"]["step"]["recipient"] = "another.test".into();
    assert!(crate::mandate::inspect(args).is_err());
    Ok(())
}
