use super::*;
use std::{
    sync::{Arc, Barrier},
    thread,
};

impl Book {
    pub(crate) fn fixture() -> Self {
        let book = Self::open(
            Designation::fixture(1),
            BTreeSet::from(["session-1".into(), "job-1".into(), "token-1".into()]),
        )
        .unwrap();
        book.observe(1, true).unwrap();
        book
    }
}

#[test]
fn concurrent_reservations_cannot_spend_twice() -> Result<()> {
    let book = Arc::new(Book::fixture());
    let start = Arc::new(Barrier::new(2));
    let workers = ["a", "b"].map(|id| {
        let (book, start) = (book.clone(), start.clone());
        thread::spawn(move || {
            start.wait();
            book.reserve(&Purchase::fixture(id, 6000))
        })
    });
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(Result::is_ok)
            .count(),
        1
    );
    assert_eq!(book.report()?["reserved_cents"], 6000);
    Ok(())
}

#[test]
fn exact_terms_and_current_evidence_at_execution() -> Result<()> {
    let book = Book::fixture();
    let p = Purchase::fixture("purchase-1", 6000);
    book.reserve(&p)?;
    let mut changed = p.clone();
    changed.terms_ref = "different".into();
    assert!(book.accept(&changed).is_err());
    book.observe(2, false)?;
    assert!(book.accept(&p).is_err());
    assert!(book.observe(1, true).is_err());
    book.observe(3, true)?;
    book.accept(&p)?;
    assert!(book.accept(&p).is_err());
    assert!(book.release(&p).is_err());
    assert_eq!(book.report()?["outstanding_cents"], 6000);
    let q = Purchase::fixture("purchase-2", 3000);
    book.reserve(&q)?;
    book.observe(90, true)?;
    assert!(book.accept(&q).is_err());
    book.observe(100, true)?;
    assert!(book.accept(&q).is_err());
    Ok(())
}

#[test]
fn invalid_offers_and_member_evidence_fail_closed() -> Result<()> {
    let book = Book::fixture();
    let p = Purchase::fixture("purchase-1", 6000);
    for bound in [None, Some(u64::MAX), Some(5000)] {
        let mut changed = p.clone();
        changed.renewal_cents = bound;
        assert!(book.reserve(&changed).is_err());
    }
    let mut spoof = p.clone();
    spoof.principal = "Creator".into();
    assert!(book.reserve(&spoof).is_err());
    let mut grant = Designation::fixture(1);
    grant.capacity = "Creator acting for itself".into();
    assert!(grant.check(&p, 1).is_err());
    grant = Designation::fixture(1);
    grant.receipt.clear();
    assert!(grant.check(&p, 1).is_err());
    assert_eq!(book.report()?["remaining_cents"], 10000);
    Ok(())
}

#[test]
fn restart_preserves_commitments_and_receipts_after_withdrawal() -> Result<()> {
    let book = Book::fixture();
    let mut p = Purchase::fixture("purchase-1", 6000);
    p.renewal_cents = Some(1000);
    let q = Purchase::fixture("purchase-2", 3000);
    for offer in [&p, &q] {
        book.reserve(offer)?;
        book.accept(offer)?;
    }
    assert!(book.reserve(&Purchase::fixture("excess", 1)).is_err());
    book.withdraw()?;
    let before = book.checkpoint()?;
    let restored = Book::restore(&before)?;
    assert_eq!(restored.report()?, book.report()?);
    assert!(restored.settle(&p, "").is_err());
    assert!(
        restored
            .settle(&Purchase::fixture("purchase-1", 5000), "r")
            .is_err()
    );
    restored.settle(&p, "r")?;
    assert!(restored.settle(&q, "r").is_err());
    assert!(restored.settle(&p, "another").is_err());
    let report = restored.report()?;
    assert_eq!(report["outstanding_cents"], 4000);
    assert_eq!(report["spent_cents"], 6000);
    assert_eq!(report["remaining_cents"], 0);
    assert_eq!(report["active_access"], json!([]));
    assert_eq!(report["active"], false);
    let mut malformed = before;
    malformed["events"].as_array_mut().unwrap().remove(0);
    assert!(Book::restore(&malformed).is_err());
    Ok(())
}

#[test]
fn replacement_does_not_reset_budget_or_reuse_instruction_ids() -> Result<()> {
    let book = Book::fixture();
    let p = Purchase::fixture("purchase-1", 6000);
    let mut q = Purchase::fixture("purchase-2", 3000);
    book.reserve(&p)?;
    book.accept(&p)?;
    book.reserve(&q)?;
    book.replace(Designation::fixture(2))?;
    book.observe(2, true)?;
    assert!(book.accept(&q).is_err());
    q.designation = 2;
    assert!(book.reserve(&q).is_err());
    q.instruction_id = "replacement".into();
    q.amount_cents = 4001;
    assert!(book.reserve(&q).is_err());
    q.amount_cents = 4000;
    book.reserve(&q)?;
    book.accept(&q)?;
    assert_eq!(book.report()?["outstanding_cents"], 10000);
    assert_eq!(book.report()?["remaining_cents"], 0);
    Ok(())
}

#[test]
fn a_pending_successor_cannot_spend_or_erase_a_late_settlement() -> Result<()> {
    let book = Book::fixture();
    let accepted = Purchase::fixture("invoice", 6000);
    let queued = Purchase::fixture("draft", 3000);
    book.reserve(&accepted)?;
    book.accept(&accepted)?;
    book.reserve(&queued)?;
    let issue = "a".repeat(64);
    let before = book.checkpoint()?;
    assert!(
        book.await_registration("no-issue", Designation::fixture(2))
            .is_err()
    );
    assert_eq!(book.checkpoint()?, before);
    book.await_registration(&issue, Designation::fixture(2))?;
    let next = Designation::fixture(2);
    let register =
        |book: &Book| book.register_replacement(&issue, &next.receipt, &next.registration);
    assert!(register(&book).is_err());
    assert!(book.accept(&queued).is_err());
    assert!(book.replace(Designation::fixture(2)).is_err());
    assert!(
        book.await_registration(&issue, Designation::fixture(2))
            .is_err()
    );
    book.settle(&accepted, "late-receipt")?;
    let resumed = Book::restore(&book.checkpoint()?)?;
    assert_eq!(resumed.report()?, book.report()?);
    resumed.observe(6, true)?;
    let waiting = resumed.checkpoint()?;
    assert!(
        resumed
            .register_replacement(&"b".repeat(64), &next.receipt, &next.registration)
            .is_err()
    );
    assert!(
        resumed
            .register_replacement(&issue, "wrong", &next.registration)
            .is_err()
    );
    assert!(
        resumed
            .register_replacement(&issue, &next.receipt, "wrong")
            .is_err()
    );
    let mut offer = Purchase::fixture("fresh", 4000);
    assert!(resumed.reserve(&offer).is_err());
    offer.designation = 2;
    assert!(resumed.reserve(&offer).is_err());
    assert_eq!(resumed.checkpoint()?, waiting);
    register(&resumed)?;
    assert!(register(&resumed).is_err());
    assert!(resumed.settle(&accepted, "late-receipt").is_err());
    resumed.reserve(&offer)?;
    let state = resumed.report()?;
    assert_eq!(state["spent_cents"], 6000);
    assert_eq!(state["outstanding_cents"], 0);
    assert_eq!(state["remaining_cents"], 0);
    assert_eq!(state["orders"]["draft"]["status"], "released");
    assert!(state.get("pending_issue_sha256").is_none());
    assert_eq!(Book::restore(&resumed.checkpoint()?)?.report()?, state);
    Ok(())
}

#[test]
fn withdrawal_or_review_deadline_stops_a_delayed_registration() -> Result<()> {
    let issue = "c".repeat(64);
    let next = Designation::fixture(2);
    for now in [6, next.review_at, next.expires_at] {
        let book = Book::fixture();
        book.await_registration(&issue, Designation::fixture(2))?;
        book.observe(now, true)?;
        if now == 6 {
            book.withdraw()?;
        }
        let resumed = Book::restore(&book.checkpoint()?)?;
        assert!(
            resumed
                .register_replacement(&issue, &next.receipt, &next.registration)
                .is_err()
        );
        assert!(resumed.replace(Designation::fixture(2)).is_err());
        assert_eq!(resumed.report()?["active"], false);
        assert_eq!(resumed.report()?, book.report()?);
    }
    Ok(())
}

#[test]
fn reissuing_a_pending_replacement_invalidates_earlier_evidence() -> Result<()> {
    let first = "a".repeat(64);
    let last = "b".repeat(64);
    let next = Designation::fixture(2);
    let book = Book::fixture();
    book.await_registration(&first, Designation::fixture(2))?;
    book.observe(2, true)?;
    book.await_registration(&last, Designation::fixture(2))?;
    let restored = Book::restore(&book.checkpoint()?)?;
    assert!(
        restored
            .await_registration(&first, Designation::fixture(2))
            .is_err()
    );
    assert_eq!(restored.report()?["pending_issue_sha256"], last);
    let register = |issue| restored.register_replacement(issue, &next.receipt, &next.registration);
    assert!(register(&last).is_err());
    restored.observe(3, true)?;
    assert!(register(&first).is_err());
    register(&last)?;
    assert!(
        restored
            .await_registration(&last, Designation::fixture(2))
            .is_err()
    );
    assert_eq!(restored.report()?["designation"]["version"], 2);
    assert_eq!(
        Book::restore(&restored.checkpoint()?)?.report()?,
        restored.report()?
    );
    Ok(())
}

#[test]
fn successor_cannot_expand_period_or_reuse_old_eligibility() -> Result<()> {
    let book = Book::fixture();
    let mut successor = Designation::fixture(2);
    successor.limit_cents += 1;
    assert!(book.replace(successor).is_err());
    let mut p = Purchase::fixture("p", 100);
    p.designation = 2;
    book.replace(Designation::fixture(2))?;
    assert!(book.reserve(&p).is_err());
    book.observe(2, true)?;
    book.reserve(&p)?;
    assert_eq!(
        Book::restore(&book.checkpoint()?)?.report()?,
        book.report()?
    );
    Ok(())
}

#[test]
fn projection_replays_full_history_and_refuses_injected_balances() -> Result<()> {
    let book = Book::open(Designation::fixture(1), BTreeSet::new())?;
    book.observe(1, true)?;
    let p = Purchase::fixture("purchase-1", 6000);
    book.reserve(&p)?;
    book.accept(&p)?;
    let mut args = json!({"kind":"mandate","history":book.checkpoint()?});
    let view = inspect(args.clone())?;
    assert_eq!(view["read_only"], true);
    assert_eq!(view["report"]["remaining_cents"], 4000);
    args["history"]["balance"] = json!(9999);
    assert!(inspect(args).is_err());
    Ok(())
}
