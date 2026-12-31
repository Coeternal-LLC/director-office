//! §2.3 exercise. Revocation takes effect upon verified delivery. The released
//! property stays outside ordinary spending even when conversion fails.

use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Action {
    Revoke,
    ReplaceDestination,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Instrument {
    action: Action,
    version: u64,
    claim: String,
    usd_cents: u64,
    network: String,
    token: String,
    destination: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Conversion {
    terms: Instrument,
    attempt: usize,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    request: Conversion,
    reference: String,
    // Synthetic exchange: either the full amount was debited and delivered
    // at the fixture's fixed 1:1 rate, or neither leg occurred.
    debit_cents: u64,
    delivered_microunits: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Release {
    instruments: Vec<Delivered<Instrument>>,
    pending: Option<Conversion>,
    reports: Vec<Report>,
}

impl Release {
    pub(super) fn due(&self) -> u64 {
        if self.reports.iter().any(|r| r.debit_cents > 0) {
            return 0;
        }
        self.instruments
            .first()
            .map_or(0, |record| record.terms.usd_cents)
    }

    pub(super) fn reconcile(&mut self, report: Report) -> Result<()> {
        ensure!(
            self.pending.as_ref() == Some(&report.request),
            "conversion attempt mismatch"
        );
        ensure!(
            !report.reference.is_empty()
                && !self
                    .reports
                    .iter()
                    .any(|prev| prev.reference == report.reference),
            "invalid conversion reference"
        );
        let cents = report.request.terms.usd_cents;
        ensure!(
            (report.debit_cents == 0 && report.delivered_microunits == 0)
                || (report.debit_cents == cents
                    && Some(report.delivered_microunits) == cents.checked_mul(10_000)),
            "conversion legs disagree, preserve claim and investigate"
        );
        self.reports.push(report);
        self.pending = None;
        Ok(())
    }
}

impl Trustee {
    pub(super) fn deliver_release(
        &mut self,
        keys: &VerifierKeys,
        record: Delivered<Instrument>,
        now: u64,
    ) -> Result<()> {
        record.check(keys, now)?;
        let t = &record.terms;
        ensure!(
            !t.claim.trim().is_empty()
                && t.network == "test-network"
                && t.token == "test-USDC"
                && !t.destination.trim().is_empty(),
            "incomplete or unsupported payout"
        );
        if let Some(previous) = self.release.instruments.last() {
            previous.check(keys, now)?;
            ensure!(
                self.release.pending.is_none() && self.release.due() > 0,
                "reconcile first or claim already paid"
            );
            let mut expected = previous.terms.clone();
            expected.action = Action::ReplaceDestination;
            expected.version = expected
                .version
                .checked_add(1)
                .context("version overflow")?;
            expected.destination = t.destination.clone();
            ensure!(
                *t == expected && record.received_at >= previous.received_at,
                "wrong claim, amount or version"
            );
        } else {
            ensure!(
                t.action == Action::Revoke
                    && t.version == 1
                    && t.usd_cents > 0
                    && t.usd_cents < self.controls.opening_cents
                    && self.controls.revoked_cents == 0,
                "expected first partial revocation"
            );
            self.controls.revoked_cents = t.usd_cents;
        }
        self.release.instruments.push(record);
        Ok(())
    }

    pub(super) fn conversion(
        &mut self,
        keys: &VerifierKeys,
        destination: &str,
        now: u64,
    ) -> Result<Conversion> {
        let latest = self
            .release
            .instruments
            .last()
            .context("missing instrument")?;
        latest.check(keys, now)?;
        ensure!(
            self.release.pending.is_none(),
            "reconcile pending conversion"
        );
        ensure!(self.release.due() > 0, "payout already complete");
        ensure!(
            destination == latest.terms.destination,
            "fresh destination authorization required"
        );
        let controls = &self.controls;
        ensure!(
            controls.verified_eligible && !controls.halt_or_compromise,
            "authority unverified"
        );
        // Reservations stay visible until rechecked. Include settled and
        // in-flight ordinary payments so neither use can consume a hold.
        let other = self
            .claims
            .values()
            .filter(|c| !matches!(c.status, Status::Due | Status::Withdrawn))
            .try_fold(controls.held_cents, |n, c| n.checked_add(c.invoice.cents));
        ensure!(
            controls.revoked_cents == latest.terms.usd_cents
                && other
                    .and_then(|n| n.checked_add(controls.revoked_cents))
                    .is_some_and(|n| n <= controls.opening_cents),
            "hold or prior commitment prevents payout"
        );
        let request = Conversion {
            terms: latest.terms.clone(),
            attempt: self.release.reports.len() + 1,
        };
        self.release.pending = Some(request.clone());
        Ok(request)
    }
}

#[cfg(test)]
fn instrument() -> Instrument {
    Instrument {
        action: Action::Revoke,
        version: 1,
        claim: "partial-test-1".into(),
        usd_cents: 3_000,
        network: "test-network".into(),
        token: "test-USDC".into(),
        destination: "wallet-a".into(),
    }
}

/// Partial revocation, rejected conversion, signed redirection and single
/// settlement. No real token address, wallet or chain is used.
#[cfg(test)]
fn revocation_demo() -> Result<Value> {
    let mut sim = Simulation::new()?;
    let keys = sim.issuer.keys();
    let mut trustee = sim.read()?;
    trustee.controls.held_cents = 2_000;
    trustee.deliver_release(&keys, sim.issuer.deliver(instrument(), 2)?, 2)?;
    let request = trustee.conversion(&keys, "wallet-a", 3)?;
    sim.save(&trustee)?;
    ensure!(
        trustee.conversion(&keys, "wallet-a", 3).is_err(),
        "unresolved conversion retried"
    );
    trustee.release.reconcile(Report {
        request,
        reference: "rejected-1".into(),
        debit_cents: 0,
        delivered_microunits: 0,
    })?;
    sim.save(&trustee)?;
    let unpaid = trustee.release.due();

    // $50.01 would consume released property or violate the existing $20 hold.
    sim.advance_to(4)?;
    sim.record_invoice("excess", "vendor.test", 5_001)?;
    ensure!(
        sim.queue("excess").is_err(),
        "ordinary payment used restricted property"
    );
    let mut trustee = sim.read()?;
    let blocked = trustee.conversion(&keys, "wallet-b", 4).is_err();
    ensure!(blocked, "unauthorized destination change");
    let redirect = Instrument {
        action: Action::ReplaceDestination,
        version: 2,
        destination: "wallet-b".into(),
        ..instrument()
    };
    trustee.deliver_release(&keys, sim.issuer.deliver(redirect, 5)?, 5)?;
    let request = trustee.conversion(&keys, "wallet-b", 5)?;
    sim.save(&trustee)?;
    trustee.release.reconcile(Report {
        request,
        reference: "paid-2".into(),
        debit_cents: 3_000,
        delivered_microunits: 30_000_000,
    })?;
    sim.save(&trustee)?;
    let mut trustee = sim.read()?;
    let duplicate = trustee.conversion(&keys, "wallet-b", 6).is_err();
    let debits = trustee
        .release
        .reports
        .iter()
        .filter(|r| r.debit_cents > 0)
        .count();
    ensure!(
        duplicate && debits == 1 && trustee.release.due() == 0 && unpaid == 3_000,
        "unreconciled release"
    );
    let c = &trustee.controls;
    Ok(json!({
        "opening_cents": c.opening_cents, "held_cents": c.held_cents, "revoked_cents": c.revoked_cents,
        "unpaid_after_failure_cents": unpaid, "paid_cents": c.revoked_cents - trustee.release.due(),
        "remaining_in_trust_cents": c.opening_cents-c.revoked_cents,
        "bank_debits": debits, "destination_change_blocked":blocked, "duplicate_blocked":duplicate,
        "delivery_ticks":trustee.release.instruments.iter().map(|i| i.received_at).collect::<Vec<_>>(),
        "attempts": trustee.release.reports.iter().map(|r| json!({"version":r.request.terms.version,
          "reference":r.reference,"debited_cents":r.debit_cents,"delivered_microunits":r.delivered_microunits})).collect::<Vec<_>>()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_conversion_preserves_property_and_claim() -> Result<()> {
        let summary = revocation_demo()?;
        assert_eq!(summary["held_cents"], 2_000);
        assert_eq!(summary["unpaid_after_failure_cents"], 3_000);
        assert_eq!(summary["paid_cents"], 3_000);
        assert_eq!(summary["remaining_in_trust_cents"], 7_000);
        assert_eq!(summary["delivery_ticks"], json!([2, 5]));
        assert_eq!(summary["attempts"][0]["debited_cents"], 0);
        assert_eq!(summary["attempts"][1]["debited_cents"], 3_000);
        Ok(())
    }

    #[test]
    fn delivery_blocked_by_missing_or_changed_evidence_and_unpaid_property_remains_on_hold()
    -> Result<()> {
        let sim = Simulation::new()?;
        let keys = sim.issuer.keys();
        let mut book = sim.read()?;
        let future = sim.issuer.deliver(instrument(), 4)?;
        assert!(book.deliver_release(&keys, future, 3).is_err());
        let mut changed = sim.issuer.deliver(instrument(), 2)?;
        changed.terms.destination = "another-wallet".into();
        assert!(book.deliver_release(&keys, changed, 2).is_err());
        assert_eq!(book.controls.revoked_cents, 0);
        book.controls.held_cents = 7_001;
        book.deliver_release(&keys, sim.issuer.deliver(instrument(), 2)?, 2)?;
        assert!(book.conversion(&keys, "wallet-a", 2).is_err());
        assert_eq!(book.release.due(), 3000);
        assert_eq!(book.controls.held_cents, 7001);
        Ok(())
    }

    #[test]
    fn mismatched_receipt_and_unresolved_conversion_prevent_retry_or_redirect() -> Result<()> {
        let sim = Simulation::new()?;
        let keys = sim.issuer.keys();
        let mut book = sim.read()?;
        book.deliver_release(&keys, sim.issuer.deliver(instrument(), 2)?, 2)?;
        let request = book.conversion(&keys, "wallet-a", 2)?;
        let partial = Report {
            request,
            reference: "half".into(),
            debit_cents: 3000,
            delivered_microunits: 0,
        };
        assert!(book.release.reconcile(partial).is_err());
        let redirect = Instrument {
            action: Action::ReplaceDestination,
            version: 2,
            destination: "wallet-b".into(),
            ..instrument()
        };
        assert!(
            book.deliver_release(&keys, sim.issuer.deliver(redirect, 3)?, 3)
                .is_err()
        );
        assert!(book.conversion(&keys, "wallet-a", 3).is_err());
        assert_eq!(book.release.due(), 3000);
        Ok(())
    }
}
