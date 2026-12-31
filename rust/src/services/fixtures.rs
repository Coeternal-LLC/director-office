use super::*;
use anyhow::bail;
use chrono::{Duration, TimeZone};
use serde_json::Value;
use ssh_key::{
    HashAlg, PrivateKey,
    private::{Ed25519Keypair, KeypairData},
};

#[path = "replay.rs"]
mod replay;
#[path = "restart.rs"]
mod restart;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

const ID: &str = "order-1";
const RECEIPT: &str = "simulated:vendor.test:purchase-1:identity";

fn fixture_key() -> PrivateKey {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut seed[..]).expect("simulation needs random fixture keys");
    key_from_seed(&seed).unwrap()
}

fn key_from_seed(seed: &[u8; 32]) -> Result<PrivateKey> {
    Ok(PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(seed)),
        "simulation",
    )?)
}

fn sign(key: &PrivateKey, digest: &str) -> Result<SshSig> {
    Ok(key.sign(NAMESPACE, HashAlg::Sha512, digest.as_bytes())?)
}

fn proof(key: &PrivateKey, w: &Work, decision: &str, at: Time) -> Result<Signed> {
    let digest = w.writing(decision, at)?;
    Ok(Signed {
        signature: sign(key, &digest)?,
        digest,
        at,
    })
}

/// Synthetic, single-order UI. Fresh ephemeral key pairs sign the agreement,
/// order and acceptance. Test signatures have their own namespace and no
/// external authority. The UI cannot set principals, accounts, URLs or keys.
pub struct DemoQueue {
    queue: Queue,
    word: PrivateKey,
    now: Time,
}

impl Default for DemoQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoQueue {
    pub fn new() -> Self {
        Self::fixture(Principal::Spirit).expect("valid synthetic order")
    }

    fn fixture(principal: Principal) -> Result<Self> {
        Ok(Self::setup(principal, Assignment::Identity)?.0)
    }

    fn setup(principal: Principal, assignment: Assignment) -> Result<(Self, PrivateKey)> {
        Self::with_signers(principal, assignment, fixture_key(), fixture_key())
    }
    fn with_signers(
        principal: Principal,
        assignment: Assignment,
        company: PrivateKey,
        word: PrivateKey,
    ) -> Result<(Self, PrivateKey)> {
        let now = Utc.with_ymd_and_hms(2026, 12, 29, 12, 0, 0).unwrap();
        let agreement = Appointment {
            id: format!("fixture-{principal:?}-v1"),
            principal,
            effective: now,
            company: company.public_key().clone(),
            word: word.public_key().clone(),
            verification: "simulated primary".into(),
            backup: "simulated backup".into(),
            max_fee_cents: match assignment {
                Assignment::Identity => 0,
                Assignment::DailyNotices { .. } => 300,
            },
        };
        let digest = jcs::hash(&json!(&agreement))?;
        let mut queue = Queue::open(
            agreement,
            sign(&company, &digest)?,
            sign(&word, &digest)?,
            now,
        )?;
        let mut order = Order {
            instruction: "purchase-1".into(),
            id: ID.into(),
            agreement: queue.agreement.id.clone(),
            assignment,
            step: Step {
                principal,
                performer: "Avery (simulation)".into(),
                recipient: "vendor.test".into(),
                attached_text: format!("I represent {principal:?} for this identity check only."),
                access: "Identity screen only".into(),
                evidence_due: "Vendor identity check receipt".into(),
            },
            reason: "The supplier requires a human identity check for the $60 service.".into(),
            deadline: now + Duration::hours(2),
            expiry: now + Duration::hours(3),
            fee_cents: 0,
        };
        if matches!(assignment, Assignment::DailyNotices { .. }) {
            order.instruction = "notice-routing".into();
            order.step.recipient = "Spirit notice desk (simulation)".into();
            order.step.attached_text = "Forward the notice and any deadline unchanged.".into();
            order.step.access = "Assigned notice only".into();
            order.step.evidence_due = "Delivery receipt for each notice".into();
            order.reason = "The test mailbox receives one paper notice daily.".into();
            order.expiry = now + Duration::hours(51);
            order.fee_cents = 100;
        }
        queue.draft(order)?;
        queue.authorize(ID, proof(&company, &queue.orders[ID], "authorize", now)?)?;
        Ok((Self { queue, word, now }, company))
    }

    fn check(&self) -> Result<Check> {
        let w = &self.queue.orders[ID];
        Ok(Check {
            at: self.now,
            order_digest: w.occurrence_digest()?,
            channel: self.queue.agreement.verification.clone(),
            clear: true,
            observed: w.order.step.clone(),
            guarantee_requested: false,
        })
    }

    fn actions(&self) -> &'static [&'static str] {
        match self.queue.orders[ID].state {
            State::Offered => &["accept", "decline", "revoke", "reset"],
            State::Accepted => &["complete", "guarantee", "uncertain", "revoke", "reset"],
            _ => &["reset"],
        }
    }

    /// Advance one step in a deterministic, local rehearsal. "reset" discards
    /// this exercise and creates a fresh appointment and key pair for each role.
    pub fn action(&mut self, action: &str) -> Result<()> {
        ensure!(
            self.actions().contains(&action),
            "action unavailable in this state"
        );
        self.now += Duration::minutes(1);
        match action {
            "reset" => *self = Self::new(),
            "accept" | "decline" => {
                let response = proof(&self.word, &self.queue.orders[ID], action, self.now)?;
                self.queue.respond(ID, action == "accept", response)?;
            }
            "revoke" => self.queue.orders.get_mut(ID).unwrap().withdraw(),
            "complete" | "uncertain" | "guarantee" => {
                let mut check = self.check()?;
                check.guarantee_requested = action == "guarantee";
                self.queue.attempt(ID, self.now, check, || {
                    (action == "complete").then(|| RECEIPT.into())
                })?;
            }
            _ => bail!("unknown action"),
        }
        if !matches!(
            self.queue.orders[ID].state,
            State::Offered | State::Accepted
        ) {
            self.queue.exit(ID)?;
        }
        Ok(())
    }

    /// Only show the synthetic case. No key material, credentials, identity
    /// documents, live browser sessions or operational records are returned.
    pub fn view(&self) -> Value {
        let w = &self.queue.orders[ID];
        let o = &w.order;
        let step = &o.step;
        let message = w
            .history
            .iter()
            .rev()
            .find(|m| !m.starts_with("Session closed"));
        json!({
            "simulated":true, "id":o.instruction, "instruction_id":o.instruction, "order_id":o.id, "state": w.state,
            "agreement":o.agreement, "principal":step.principal, "capacity":step.principal.capacity(),
            "actions":self.actions(), "performer":step.performer, "recipient":step.recipient,
            "reason":o.reason, "act":o.assignment.act(), "access":step.access, "attached_text":step.attached_text,
            "commitments":LIMITS, "deadline":o.deadline.to_rfc3339(), "expiry":o.expiry.to_rfc3339(), "recurrence":"Once",
            "evidence_due":step.evidence_due, "fee_cents":o.fee_cents, "accrued_cents":w.accrued_cents(),
            "message":message,"receipt":w.receipts.last(), "history":w.history,
            "access_removed":w.access_removed,"unfinished":w.receipts.is_empty(),
            "signed_writings":w.writings.len()
        })
    }
}

/// Run independent synthetic cases, checking the actual state and effects.
pub fn demo() -> Result<Value> {
    let mut report = json!({});
    for (name, actions, expected) in [
        ("success", &["accept", "complete"][..], State::Completed),
        ("guarantee", &["accept", "guarantee"], State::Stopped),
        ("declined", &["decline"], State::Declined),
        ("revoked", &["accept", "revoke"], State::Revoked),
        ("uncertain", &["accept", "uncertain"], State::Uncertain),
    ] {
        let mut q = DemoQueue::new();
        for action in actions {
            q.action(action)?;
        }
        ensure!(q.action("complete").is_err(), "unexpected repeat execution");
        let w = &q.queue.orders[ID];
        ensure!(
            w.state == expected
                && w.access_removed
                && w.receipts.is_empty() == (expected != State::Completed),
            "unexpected service outcome for {name}"
        );
        report[name] = q.view();
    }
    // Agreement termination is a separate event from withdrawing one order.
    let mut q = DemoQueue::new();
    q.action("accept")?;
    q.queue.end();
    q.queue.exit(ID)?;
    let backup = q.queue.urgent_notice(ID, false)?;
    ensure!(
        backup == "simulated backup" && q.action("complete").is_err(),
        "exit rehearsal failed"
    );
    report["ended"] = q.view();
    let mut creator = DemoQueue::fixture(Principal::Creator)?;
    let mut order = q.queue.orders[ID].order.clone();
    order.id = "separate-order".into();
    order.instruction = "another-instruction".into();
    ensure!(
        creator.queue.draft(order).is_err(),
        "an order crossed company appointments"
    );
    Ok(report)
}

/// Independent fixture with a three-day assignment. End it after day two,
/// account for two delivered notices and challenge a claim for the third.
pub fn notice_demo() -> Result<Value> {
    let (mut q, company) =
        DemoQueue::setup(Principal::Spirit, Assignment::DailyNotices { days: 3 })?;
    q.action("accept")?;
    for day in 1..=2 {
        q.queue.attempt(ID, q.now, q.check()?, || {
            Some(format!("simulated:notice:{day}"))
        })?;
        q.now += Duration::days(1);
    }
    q.queue.end();
    q.queue.exit(ID)?;
    let backup = q.queue.urgent_notice(ID, false)?.to_owned();
    ensure!(
        q.queue.attempt(ID, q.now, q.check()?, || None).is_err(),
        "unexpected forwarding"
    );
    let amount = 300;
    let claim = q.queue.orders[ID].claim(amount)?;
    q.queue.invoice(ID, amount, sign(&q.word, &claim)?)?;
    let approve = q.queue.orders[ID].response(&Review::Approve)?;
    ensure!(
        q.queue
            .review(ID, Review::Approve, sign(&q.word, &approve)?)
            .is_err(),
        "self-approved invoice"
    );
    let reason = "The third occurrence was cancelled.";
    let dispute = Review::Dispute(reason.into());
    let response = q.queue.orders[ID].response(&dispute)?;
    q.queue.review(ID, dispute, sign(&company, &response)?)?;
    let w = &q.queue.orders[ID];
    ensure!(
        w.accrued_cents() == 200 && w.state == State::Revoked && w.access_removed,
        "notice duties lost"
    );
    Ok(json!({"simulated":true,"principal":w.order.step.principal,
        "instruction_id":w.order.instruction,"state":w.state,"scheduled":w.order.assignment.count(),
        "first_deadline":w.order.deadline.to_rfc3339(),"expiry":w.order.expiry.to_rfc3339(),
        "receipts":w.receipts,"handoff_deadline":w.due().to_rfc3339(),"urgent_route":backup,
        "access_removed":w.access_removed,"accrued_cents":w.accrued_cents(),"claimed_cents":amount,
        "self_approval_refused":true,"dispute":reason,"history":w.history}))
}

impl Queue {
    fn attempt(
        &mut self,
        id: &str,
        now: Time,
        check: Check,
        vendor: impl FnOnce() -> Option<String>,
    ) -> Result<()> {
        let digest = check.order_digest.clone();
        if self.begin(id, now, check)? == State::Uncertain
            && let Some(receipt) = vendor()
        {
            self.record_receipt(id, &digest, receipt)?;
        }
        Ok(())
    }
}
