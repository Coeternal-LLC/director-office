//! Replay Word's limited administrative appointment and signed orders.
//! Callers authenticate the appointment signers and event stream. State here
//! records observations. It cannot grant access, send an order or perform it.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

mod inspect;
pub(crate) use inspect::inspect;
use serde_json::json;
use ssh_key::{PublicKey, SshSig};

use crate::jcs;

mod billing;
#[cfg(test)]
mod fixtures;
use billing::Invoice;
pub use billing::Review;

pub type Time = DateTime<Utc>;

fn rfc3339<S: serde::Serializer>(at: &Time, out: S) -> std::result::Result<S::Ok, S::Error> {
    out.serialize_str(&at.to_rfc3339())
}
fn openssh<S: serde::Serializer>(key: &PublicKey, out: S) -> std::result::Result<S::Ok, S::Error> {
    out.serialize_str(&key.to_openssh().map_err(serde::ser::Error::custom)?)
}

pub const NAMESPACE: &str = "coeternal-simulation-word-services-v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Principal {
    Spirit,
    Creator,
}

impl Principal {
    fn capacity(self) -> &'static str {
        match self {
            Self::Spirit => "Creator as Spirit’s sole member",
            Self::Creator => "Creator acting for itself",
        }
    }
}

// One queue per appointment. Counterparties and signing roles are fixed at
// appointment, not supplied by the person trying to perform an order.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appointment {
    pub id: String,
    pub principal: Principal,
    #[serde(serialize_with = "rfc3339", deserialize_with = "inspect::date")]
    pub effective: Time,
    #[serde(serialize_with = "openssh", deserialize_with = "inspect::key")]
    pub company: PublicKey,
    #[serde(serialize_with = "openssh", deserialize_with = "inspect::key")]
    pub word: PublicKey,
    pub verification: String,
    pub backup: String,
    pub max_fee_cents: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub principal: Principal,
    pub performer: String,
    pub recipient: String,
    pub attached_text: String,
    pub access: String,
    pub evidence_due: String,
}

// Only the typed assignments below can be ordered. No facility for vendor assent,
// borrowing, trustee payments, invoice approvals or onward delegation.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Assignment {
    Identity,
    DailyNotices { days: u16 },
}
impl Assignment {
    fn act(self) -> &'static str {
        match self {
            Self::Identity => "Complete one identity check",
            Self::DailyNotices { .. } => {
                "Forward notices and deadlines only. No acceptance of process or waiver."
            }
        }
    }
    fn count(self) -> u16 {
        match self {
            Self::Identity => 1,
            Self::DailyNotices { days } => days,
        }
    }
}
const LIMITS: &str = "No commitments, payments, guarantees or further delegation";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub instruction: String,
    pub id: String,
    pub agreement: String,
    pub step: Step,
    pub assignment: Assignment,
    pub reason: String,
    #[serde(serialize_with = "rfc3339", deserialize_with = "inspect::date")]
    pub deadline: Time,
    #[serde(serialize_with = "rfc3339", deserialize_with = "inspect::date")]
    pub expiry: Time,
    pub fee_cents: u64,
}

impl Order {
    pub fn digest(&self) -> Result<String> {
        jcs::hash(&json!({
            "order":self, "capacity":self.step.principal.capacity(), "act":self.assignment.act(),
            "limits":LIMITS
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Draft,
    Offered,
    Accepted,
    Declined,
    Revoked,
    Stopped,
    Uncertain,
    Completed,
}

pub struct Work {
    order: Order,
    state: State,
    history: Vec<String>,
    writings: Vec<Signed>,
    authorized_digest: Option<String>,
    receipts: Vec<String>,
    invoice: Option<Invoice>,
    withdrawn: bool,
    access_removed: bool,
}

impl Work {
    pub fn order(&self) -> &Order {
        &self.order
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn receipts(&self) -> &[String] {
        &self.receipts
    }
    pub fn access_removed(&self) -> bool {
        self.access_removed
    }
    pub fn history(&self) -> &[String] {
        &self.history
    }

    fn change(&mut self, state: State, reason: &str) {
        self.state = state;
        self.history.push(reason.to_owned());
    }

    fn withdraw(&mut self) {
        self.withdrawn = true;
        match self.state {
            State::Draft | State::Offered | State::Accepted | State::Stopped => {
                self.change(
                    State::Revoked,
                    "Authority withdrawn. Preserve unfinished work and deadlines.",
                );
            }
            // Ending authority cannot settle an uncertain attempt or undo a receipt.
            _ => self
                .history
                .push("Authority ended. Reconcile prior activity separately.".into()),
        }
    }

    pub fn accrued_cents(&self) -> u64 {
        // The total scheduled fee is checked against the appointment at draft time.
        self.order.fee_cents * self.receipts.len() as u64
    }

    pub fn due(&self) -> Time {
        let last = self.order.assignment.count() as usize - 1;
        self.order.deadline + Duration::days(self.receipts.len().min(last) as i64)
    }

    pub fn occurrence_digest(&self) -> Result<String> {
        ensure!(
            self.receipts.len() < usize::from(self.order.assignment.count()),
            "no pending occurrence"
        );
        jcs::hash(
            &json!({"order":self.order.digest()?, "occurrence":self.receipts.len()+1,"due":self.due().to_rfc3339()}),
        )
    }

    pub fn writing(&self, decision: &str, at: Time) -> Result<String> {
        ensure!(
            matches!(decision, "authorize" | "accept" | "decline"),
            "unknown writing"
        );
        jcs::hash(&json!({
            "decision":decision, "at":at.to_rfc3339(), "digest":self.order.digest()?,
            "previous":self.writings.last().map(|s|&s.digest)
        }))
    }

    fn record_writing(&mut self, key: &PublicKey, decision: &str, proof: Signed) -> Result<()> {
        ensure!(
            proof.digest == self.writing(decision, proof.at)?,
            "writing does not match this decision"
        );
        ensure!(
            self.writings.last().is_none_or(|w| w.at <= proof.at),
            "out of order"
        );
        ensure!(
            proof.at < self.order.expiry && proof.at <= self.order.deadline,
            "order expired"
        );
        key.verify(NAMESPACE, proof.digest.as_bytes(), &proof.signature)?;
        self.writings.push(proof);
        Ok(())
    }
}

pub struct Signed {
    pub digest: String,
    pub signature: SshSig,
    pub at: Time,
}

// The caller supplies an independent observation at the moment of the step. An
// unavailable channel must not be treated as an affirmative response.
pub struct Check {
    pub at: Time,
    pub order_digest: String,
    pub channel: String,
    pub clear: bool,
    pub observed: Step,
    pub guarantee_requested: bool,
}

pub struct Queue {
    agreement: Appointment,
    orders: BTreeMap<String, Work>,
    ended: bool,
}

impl Queue {
    pub fn open(agreement: Appointment, company: SshSig, word: SshSig, now: Time) -> Result<Self> {
        ensure!(
            agreement.effective <= now,
            "appointment has not taken effect"
        );
        ensure!(
            agreement.company.key_data() != agreement.word.key_data(),
            "separate signing roles required"
        );
        ensure!(
            !agreement.id.trim().is_empty()
                && !agreement.verification.trim().is_empty()
                && !agreement.backup.trim().is_empty()
                && agreement.verification != agreement.backup,
            "incomplete appointment"
        );
        let digest = jcs::hash(&json!(&agreement))?;
        agreement
            .company
            .verify(NAMESPACE, digest.as_bytes(), &company)?;
        agreement.word.verify(NAMESPACE, digest.as_bytes(), &word)?;
        Ok(Self {
            agreement,
            orders: BTreeMap::new(),
            ended: false,
        })
    }

    pub fn draft(&mut self, order: Order) -> Result<()> {
        let step = &order.step;
        ensure!(
            !self.ended
                && self.agreement.principal == step.principal
                && self.agreement.id == order.agreement,
            "wrong or ended appointment"
        );
        ensure!(
            [
                &order.id,
                &order.instruction,
                &order.reason,
                &step.recipient,
                &step.performer,
                &step.access,
                &step.evidence_due,
                &step.attached_text
            ]
            .iter()
            .all(|v| !v.trim().is_empty()),
            "incomplete order"
        );
        let count = order.assignment.count();
        ensure!(
            count > 0
                && order
                    .deadline
                    .checked_add_signed(Duration::days(i64::from(count) - 1))
                    .is_some_and(|last| last <= order.expiry),
            "all occurrences must fit before expiry"
        );
        ensure!(
            order
                .fee_cents
                .checked_mul(count.into())
                .is_some_and(|total| total <= self.agreement.max_fee_cents),
            "total fee exceeds appointment limits"
        );
        ensure!(!self.orders.contains_key(&order.id), "duplicate order");
        ensure!(
            !self
                .orders
                .values()
                .any(|w| w.order.instruction == order.instruction
                    && (!w.receipts.is_empty()
                        || !matches!(w.state, State::Declined | State::Revoked | State::Stopped))),
            "instruction already in progress or performed"
        );
        self.orders.insert(
            order.id.clone(),
            Work {
                order,
                state: State::Draft,
                history: vec!["Draft prepared. No permission to act.".into()],
                writings: vec![],
                authorized_digest: None,
                receipts: Vec::new(),
                invoice: None,
                withdrawn: false,
                access_removed: true,
            },
        );
        Ok(())
    }

    pub fn authorize(&mut self, id: &str, proof: Signed) -> Result<()> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(
            !self.ended && proof.at >= self.agreement.effective && w.state == State::Draft,
            "no current draft"
        );
        let digest = w.order.digest()?;
        w.record_writing(&self.agreement.company, "authorize", proof)?;
        w.authorized_digest = Some(digest);
        w.change(
            State::Offered,
            "Company authorization verified. Awaiting Word’s written response.",
        );
        Ok(())
    }

    pub fn respond(&mut self, id: &str, accept: bool, proof: Signed) -> Result<()> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(!self.ended && w.state == State::Offered, "no current offer");
        ensure!(
            w.authorized_digest.as_ref() == Some(&w.order.digest()?),
            "terms changed"
        );
        w.record_writing(
            &self.agreement.word,
            if accept { "accept" } else { "decline" },
            proof,
        )?;
        if accept {
            w.access_removed = false;
            w.change(
                State::Accepted,
                "Word accepted. Check withdrawal and scope before acting.",
            );
        } else {
            w.change(
                State::Declined,
                "Word declined. A replacement needs a new authorization.",
            );
        }
        Ok(())
    }

    pub fn work(&self, id: &str) -> Result<&Work> {
        self.orders.get(id).context("unknown order")
    }

    pub fn withdraw(&mut self, id: &str) -> Result<()> {
        self.orders.get_mut(id).context("unknown order")?.withdraw();
        Ok(())
    }

    /// Record the outcome of the final authority check. A passing check puts
    /// the occurrence into Uncertain until a matching receipt is supplied.
    /// This function never calls a vendor or returns authority to do so.
    pub fn begin(&mut self, id: &str, now: Time, check: Check) -> Result<State> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(
            !self.ended && w.state == State::Accepted,
            "no accepted order in force"
        );
        // Replaying the last instruction cannot prepay or perform tomorrow’s task.
        if !w.receipts.is_empty() {
            ensure!(
                now > w.due() - Duration::days(1),
                "next notice window not yet open"
            );
        }
        let reason = if now >= w.order.expiry || now > w.due() {
            Some("Order expired or past deadline. Preserve the deadline and request instructions.")
        } else if !check.clear
            || check.at != now
            || w.writings.last().is_none_or(|s| s.at > now)
            || ![&self.agreement.verification, &self.agreement.backup].contains(&&check.channel)
            || check.order_digest != w.occurrence_digest()?
            || w.authorized_digest.as_ref() != Some(&w.order.digest()?)
        {
            Some("Current authority could not be verified. Stop and request instructions.")
        } else if check.guarantee_requested {
            Some("Vendor requested a guarantee. Stop and request new instructions.")
        } else if check.observed != w.order.step {
            Some(
                "Customer, performer, recipient, text or access changed. Request new instructions.",
            )
        } else {
            None
        };
        if let Some(reason) = reason {
            w.change(State::Stopped, reason);
            return Ok(w.state);
        }
        w.change(
            State::Uncertain,
            "Step attempted. Reconcile any missing receipt before retrying.",
        );
        Ok(w.state)
    }

    pub fn record_receipt(&mut self, id: &str, digest: &str, receipt: String) -> Result<()> {
        ensure!(
            !receipt.trim().is_empty()
                && !self.orders.values().any(|w| w.receipts.contains(&receipt)),
            "missing or reused receipt"
        );
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(w.state == State::Uncertain, "no outstanding attempt");
        ensure!(
            w.occurrence_digest()? == digest,
            "receipt belongs to another order"
        );
        w.receipts.push(receipt);
        if w.receipts.len() == w.order.assignment.count() as usize {
            w.change(
                State::Completed,
                match w.order.assignment {
                    Assignment::Identity => {
                        "Identity receipt recorded. The supplier contract remains a separate act."
                    }
                    Assignment::DailyNotices { .. } => "All scheduled notice receipts recorded.",
                },
            );
        } else if self.ended || w.withdrawn {
            w.change(
                State::Revoked,
                "Late receipt reconciled. Future work stays cancelled.",
            );
        } else {
            w.change(
                State::Accepted,
                "Notice receipt recorded. Recheck authority for the next occurrence.",
            );
        }
        Ok(())
    }

    pub fn end(&mut self) {
        if !self.ended {
            self.ended = true;
            for w in self.orders.values_mut() {
                w.withdraw();
            }
        }
    }

    /// Caller has independently confirmed access removal.
    pub fn exit(&mut self, id: &str) -> Result<()> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(
            !matches!(w.state, State::Draft | State::Offered | State::Accepted),
            "work still open"
        );
        if !w.access_removed {
            w.access_removed = true;
            w.history
                .push("Session closed and access removal confirmed.".into());
        }
        Ok(())
    }

    // Urgent routing remains available after withdrawal or agreement end.
    pub fn urgent_notice(&mut self, id: &str, delivered: bool) -> Result<&str> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        let target = if delivered {
            &self.agreement.verification
        } else {
            &self.agreement.backup
        };
        w.history
            .push(format!("Urgent notice for {} routed to {target}.", w.due()));
        Ok(target)
    }
}
