//! Trust §§2–4 replay under the original synthetic signature domain.
//! Every event is independently admitted by the caller. This module verifies
//! the instrument signatures and state transitions. It holds no payment key,
//! submits no instruction, and cannot establish the current log head.
use std::collections::BTreeMap;
#[cfg(test)]
use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};
use k256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
#[cfg(test)]
use k256::ecdsa::{SigningKey, signature::Signer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod replay;
mod revocation;
pub use replay::{History, replay};

#[cfg(test)]
mod simulation;
#[cfg(test)]
use simulation::{Simulation, demo, demo_with_invoices};

#[cfg(test)]
mod tests;

const TRUST: &str = "Coeternal Trust / Spirit / synthetic";
const MEMBER: &str = "Creator approves as Spirit's member";
const COMPANY: &str = "Spirit signs";
const PAYMENT: &str = "Spirit payment system";

fn payload(role: &str, body: &impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(TRUST, role, body))?)
}

fn verify(key: &VerifyingKey, role: &str, body: &impl Serialize, sig: &[u8]) -> Result<()> {
    key.verify(&payload(role, body)?, &Signature::from_slice(sig)?)
        .context("invalid simulation evidence")
}

// The trustee sees verification keys only. Creator acting for itself, a
// payment-system signature and an affirmative member decision are distinct.
pub struct VerifierKeys {
    member: VerifyingKey,
    spirit: VerifyingKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivered<T> {
    terms: T,
    member_decision: Vec<u8>,
    spirit_signature: Vec<u8>,
    received_at: u64,
}

impl<T: Serialize> Delivered<T> {
    fn check(&self, keys: &VerifierKeys, now: u64) -> Result<()> {
        ensure!(self.received_at <= now, "no delivery yet");
        verify(&keys.member, MEMBER, &self.terms, &self.member_decision)?;
        verify(&keys.spirit, COMPANY, &self.terms, &self.spirit_signature)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    system: String,
    version: u64,
    verification_key: Vec<u8>,
    effective: u64,
    expires: u64,
    limit_cents: u64,
    currency: String,
    purpose: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Direction {
    version: u64,
    payee: String,
    destination: String,
    effective: u64,
    expires: u64,
    per_invoice_cents: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    withdraw_system: String,
    withdraw_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invoice {
    principal: String,
    id: String,
    purpose: String,
    payee: String,
    destination: String,
    currency: String,
    cents: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConflictApproval {
    disclosed_claim: Invoice,
    disinterested: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Instruction {
    message_id: String,
    system: String,
    version: u64,
    issued_at: u64,
    invoice: Invoice,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    instruction: Instruction,
    signature: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Due,
    Reserved,
    Submitted,
    Unresolved,
    Settled,
    Withdrawn,
}

#[derive(Serialize, Deserialize)]
struct Claim {
    invoice: Invoice,
    message: Option<Message>,
    status: Status,
    settlement_ref: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Event {
    id: String,
    status: Status,
    cents: u64,
    at: u64,
}

// Facts independently supplied to the trustee, never asserted by a payment
// message. A missing eligibility or related-party finding blocks release.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Controls {
    verified_eligible: bool,
    halt_or_compromise: bool,
    held_cents: u64,
    revoked_cents: u64,
    opening_cents: u64,
    related_party: BTreeMap<String, bool>,
    disputed: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Trustee {
    designation: Delivered<Designation>,
    direction: Delivered<Direction>,
    withdrawal: Option<Delivered<Withdrawal>>,
    approvals: BTreeMap<String, Delivered<ConflictApproval>>,
    controls: Controls,
    release: revocation::Release,
    claims: BTreeMap<String, Claim>,
    history: Vec<Event>,
}

impl Trustee {
    fn add(&mut self, invoice: Invoice, now: u64) -> Result<()> {
        let id = invoice.id.clone();
        ensure!(
            !id.trim().is_empty() && !self.claims.contains_key(&id),
            "missing or duplicate invoice"
        );
        ensure!(
            invoice.cents > 0
                && !invoice.payee.trim().is_empty()
                && !invoice.destination.trim().is_empty(),
            "incomplete invoice"
        );
        self.claims.insert(
            id.clone(),
            Claim {
                invoice,
                message: None,
                status: Status::Due,
                settlement_ref: None,
            },
        );
        self.record(&id, Status::Due, now);
        Ok(())
    }

    fn record(&mut self, id: &str, status: Status, at: u64) {
        let claim = self.claims.get_mut(id).expect("record an existing claim");
        claim.status = status;
        self.history.push(Event {
            id: id.to_owned(),
            status,
            cents: claim.invoice.cents,
            at,
        });
    }

    // §3.3 and §3.6. Run the same validation at reservation and immediately
    // before submission. The current invoice enters the sum exactly once.
    fn check(&self, keys: &VerifierKeys, message: &Message, now: u64) -> Result<()> {
        let instruction = &message.instruction;
        let invoice = &instruction.invoice;
        let controls = &self.controls;
        ensure!(
            controls.verified_eligible && !controls.halt_or_compromise,
            "payment authority suspended"
        );
        ensure!(self.withdrawal.is_none(), "designation withdrawn");
        let issued = instruction.issued_at;
        self.designation.check(keys, issued)?;
        self.direction.check(keys, now)?;
        let d = &self.designation.terms;
        ensure!(
            d.effective <= issued && issued <= now && now < d.expires,
            "designation inactive"
        );
        ensure!(
            instruction.system == d.system && instruction.version == d.version,
            "wrong designation"
        );
        let key = VerifyingKey::from_sec1_bytes(&d.verification_key)?;
        verify(&key, PAYMENT, instruction, &message.signature)?;
        ensure!(
            !instruction.message_id.trim().is_empty(),
            "missing message identifier"
        );
        ensure!(
            invoice.principal == "Spirit"
                && invoice.currency == d.currency
                && invoice.purpose == d.purpose,
            "outside designation"
        );
        let direction = &self.direction.terms;
        ensure!(
            direction.effective <= now && now < direction.expires,
            "direction inactive"
        );
        ensure!(
            direction.payee == invoice.payee
                && direction.destination == invoice.destination
                && invoice.cents <= direction.per_invoice_cents,
            "outside direction"
        );
        let claim = self.claims.get(&invoice.id).context("unknown obligation")?;
        ensure!(
            claim.invoice == *invoice && !controls.disputed.contains(&invoice.id),
            "disputed or unmatched invoice"
        );
        if *controls
            .related_party
            .get(&invoice.payee)
            .context("unverified relationship")?
        {
            let consent = self
                .approvals
                .get(&invoice.id)
                .context("conflict approval required")?;
            consent.check(keys, now)?;
            ensure!(
                consent.terms.disclosed_claim == *invoice && consent.terms.disinterested,
                "conflict approval inadequate"
            );
        }
        let mut total = invoice.cents;
        for (id, prior) in &self.claims {
            if *id == invoice.id {
                continue;
            }
            ensure!(
                !prior
                    .message
                    .as_ref()
                    .is_some_and(|m| m.instruction.message_id == instruction.message_id),
                "message already used"
            );
            if !matches!(prior.status, Status::Due | Status::Withdrawn) {
                total = total
                    .checked_add(prior.invoice.cents)
                    .context("payment sum overflow")?;
            }
        }
        let available = controls
            .opening_cents
            .checked_sub(controls.held_cents)
            .and_then(|n| n.checked_sub(controls.revoked_cents))
            .context("unavailable property")?;
        ensure!(
            total <= available && total <= d.limit_cents,
            "insufficient available property or limit"
        );
        Ok(())
    }

    fn queue(&mut self, keys: &VerifierKeys, message: Message, now: u64) -> Result<()> {
        self.check(keys, &message, now)?;
        let id = message.instruction.invoice.id.clone();
        let claim = self.claims.get_mut(&id).context("unknown obligation")?;
        ensure!(
            claim.status == Status::Due && claim.message.is_none(),
            "invoice already attempted"
        );
        claim.message = Some(message);
        self.record(&id, Status::Reserved, now);
        Ok(())
    }

    fn withdraw(
        &mut self,
        keys: &VerifierKeys,
        notice: Delivered<Withdrawal>,
        now: u64,
    ) -> Result<()> {
        notice.check(keys, now)?;
        ensure!(
            self.withdrawal.is_none()
                && notice.terms.withdraw_system == self.designation.terms.system
                && notice.terms.withdraw_version == self.designation.terms.version,
            "withdrawal does not match a live designation"
        );
        self.withdrawal = Some(notice);
        let queued: Vec<_> = self
            .claims
            .iter()
            .filter(|(_, c)| c.status == Status::Reserved)
            .map(|(id, _)| id.clone())
            .collect();
        for id in queued {
            self.record(&id, Status::Withdrawn, now);
        }
        Ok(())
    }

    fn submit(&mut self, keys: &VerifierKeys, id: &str, now: u64) -> Result<Instruction> {
        let claim = self.claims.get(id).context("unknown obligation")?;
        ensure!(
            claim.status == Status::Reserved,
            "no queued message or prior attempt"
        );
        let message = claim
            .message
            .as_ref()
            .context("ordinary payment message required")?;
        self.check(keys, message, now)?;
        ensure!(
            message.instruction.invoice == claim.invoice,
            "message does not match queued invoice"
        );
        let instruction = message.instruction.clone();
        self.record(id, Status::Submitted, now);
        Ok(instruction)
    }

    // A halt or withdrawal stops new payments. Reconciliation of an existing
    // attempt remains possible and must not cause another bank submission.
    fn reconcile(&mut self, id: &str, bank: &Bank, now: u64) -> Result<()> {
        let claim = self.claims.get(id).context("unknown obligation")?;
        ensure!(
            matches!(claim.status, Status::Submitted | Status::Unresolved),
            "no unsettled transfer"
        );
        let receipt = bank
            .get(id)
            .context("no receipt yet, keep transfer outstanding")?;
        let message = claim.message.as_ref().context("missing original message")?;
        ensure!(
            claim.invoice == receipt.invoice
                && receipt.message_id == message.instruction.message_id
                && !receipt.reference.trim().is_empty(),
            "bank receipt mismatch"
        );
        ensure!(
            !self
                .claims
                .values()
                .any(|other| other.settlement_ref.as_ref() == Some(&receipt.reference)),
            "settlement reference already used"
        );
        let claim = self.claims.get_mut(id).context("unknown obligation")?;
        claim.settlement_ref = Some(receipt.reference.clone());
        self.record(id, Status::Settled, now);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    message_id: String,
    invoice: Invoice,
    reference: String,
}

type Bank = BTreeMap<String, Receipt>;

#[cfg(test)]
fn checkpoint(path: &Path, state: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("checkpoint directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, state)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
