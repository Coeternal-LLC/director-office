//! Supplier S1. Only the frozen comparison uses closed positive observations.
//! The comparison concerns institutional effect only. No call accepts terms or releases funds.
use super::{
    Evaluator, booleans,
    redline::{self, Party, Restrictions},
    truth,
};
use crate::{
    jcs,
    mandate::{Book, Purchase},
    services::{Assignment, Principal, State, Work},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const RULE: &str = include_str!("supplier.l4");

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Facts {
    price: Option<u64>,
    renewal: Option<u64>,
    available: Option<u64>,
    original_version: Option<u64>,
    current_version: Option<u64>,
    matching_grant: bool,
    registered: bool,
    eligible: bool,
    identity_received: bool,
    receipt_disputed: bool,
    verifier_failed: bool,
    express_ban: bool,
    ordinary_course_disputed: bool,
    requested_purchase: bool,
    requested_guarantee: bool,
    administrative_role: bool,
    submitted: bool,
    bank_receipt: bool,
    payment_withdrawal: bool,
    queued_payment: bool,
    accepted_invoice: bool,
}

impl Facts {
    fn program(&self) -> String {
        let mut program = String::new();
        for (name, n) in [
            ("priceCents", self.price),
            ("renewalCents", self.renewal),
            ("availableCents", self.available),
            ("originalVersion", self.original_version),
            ("currentVersion", self.current_version),
        ] {
            program.push_str(&format!("{name} MEANS {}\n", n.unwrap_or(0)));
        }
        for (name, b) in [
            (
                "hasAmounts",
                self.price.is_some() && self.renewal.is_some() && self.available.is_some(),
            ),
            (
                "hasVersions",
                self.original_version.is_some() && self.current_version.is_some(),
            ),
            ("matchingGrant", self.matching_grant),
            ("registeredAgent", self.registered),
            ("eligibleOffice", self.eligible),
            ("identityReceived", self.identity_received),
            ("receiptDisputed", self.receipt_disputed),
            ("verifierFailed", self.verifier_failed),
            ("expressBan", self.express_ban),
            ("courseDisputed", self.ordinary_course_disputed),
            ("purchaseRequested", self.requested_purchase),
            ("guaranteeRequested", self.requested_guarantee),
            ("administrativeRole", self.administrative_role),
            ("submitted", self.submitted),
            ("bankReceipt", self.bank_receipt),
            ("paymentWithdrawal", self.payment_withdrawal),
            ("queuedPayment", self.queued_payment),
            ("acceptedInvoice", self.accepted_invoice),
        ] {
            program.push_str(&format!("{name} MEANS {}\n", truth(b)))
        }
        program.push_str(RULE);
        program
    }

    fn ask(&self, evaluate: &Evaluator<'_>, question: &str) -> Result<bool> {
        let program = format!("{}#EVAL {question}\n", self.program());
        Ok(booleans(evaluate, &program)?[0])
    }

    fn evaluate(&self, evaluate: &Evaluator<'_>) -> Result<BTreeSet<&'static str>> {
        let mut program = self.program();
        let questions = [
            ("covered", "covered"),
            ("interpretation-open", "interpretationOpen"),
            ("need-receipt", "needReceipt"),
            ("receipt-disputed", "receiptDisputed"),
            ("verifier-failed", "verifierFailed"),
            ("express-ban", "expressBan"),
            ("known-violation", "knownViolation"),
            ("over-budget", "overBudget"),
            ("former-agent", "formerAgent"),
            ("guarantee-excluded", "guaranteeExcluded"),
            ("reconcile", "reconcile"),
            ("bank-receipt", "bankReceipt"),
            ("stop-queued", "stopQueued"),
            ("unpaid-claim", "unpaidClaim"),
        ];
        for (_, q) in questions {
            program.push_str(&format!("#EVAL {q}\n"))
        }
        let answers = booleans(evaluate, &program)?;
        Ok(questions
            .into_iter()
            .zip(answers)
            .filter_map(|((name, _), yes)| yes.then_some(name))
            .collect())
    }
}

/// Read observations only. Expected answers are consumed separately by the test.
pub fn replay(
    evaluate: &Evaluator<'_>,
    source: &Value,
    frames: &Value,
    reading: &[u8],
) -> Result<Value> {
    ensure!(
        source["reading"] == jcs::sha256(reading),
        "different reading"
    );
    let mut results = json!({});
    for (id, case) in source["cases"].as_object().context("missing cases")? {
        let frame = &frames["frames"][case["frame"].as_str().context("frame")?];
        ensure!(case["frame_sha256"] == jcs::hash(frame)?);
        let mut values = json!({});
        for (name, fact) in case["admitted"].as_object().context("admissions")? {
            ensure!(fact["source"].as_str().is_some_and(|s| !s.is_empty()));
            values[name] = fact["value"].clone();
        }
        let facts: Facts = serde_json::from_value(values)?;
        results[id] = json!({"findings":facts.evaluate(evaluate)?,"frame_sha256":case["frame_sha256"],"admitted":case["admitted"]});
    }
    Ok(
        json!({"cases":results,"editions":source["drafts"],"rule":jcs::sha256(RULE.as_bytes()),"l4":super::PIN}),
    )
}

fn offer(m: &Value, p: &Purchase) -> Result<Facts> {
    let d = &m["designation"];
    let now = m["now"].as_u64().context("clock")?;
    let mut available = m["remaining_cents"].as_u64().context("budget")?;
    let order = &m["orders"][&p.instruction_id];
    if order["status"] == "reserved" && order["offer"] == serde_json::to_value(p)? {
        available = available
            .checked_add(p.amount_cents)
            .and_then(|n| n.checked_add(p.renewal_cents?))
            .context("unbounded reservation")?;
    }
    Ok(Facts {
        price: Some(p.amount_cents),
        renewal: p.renewal_cents,
        available: Some(available),
        original_version: Some(p.designation),
        current_version: d["version"].as_u64(),
        matching_grant: d["principal"] == p.principal
            && d["supplier"] == p.supplier
            && d["activity"] == p.service
            && d["account"] == p.account,
        eligible: m["eligible"] == true,
        registered: m["active"] == true
            && ["decision", "transmission", "receipt", "registration"]
                .iter()
                .all(|k| d[*k].as_str().is_some_and(|s| !s.is_empty()))
            && ["review_at", "expires_at"]
                .iter()
                .all(|k| d[*k].as_u64().is_some_and(|n| now < n)),
        ..Facts::default()
    })
}

/// The expected order digest and receipt reference are supplied separately
/// from the signed service record. An invitation is not a completed check.
pub struct Identity<'a> {
    pub work: &'a Work,
    pub order_digest: &'a str,
    pub expected_receipt: &'a str,
}

impl Identity<'_> {
    fn complete(&self, purchase: &Purchase) -> Result<bool> {
        let order = self.work.order();
        ensure!(
            matches!(order.assignment, Assignment::Identity)
                && order.digest()? == self.order_digest
                && order.step.principal == Principal::Spirit
                && purchase.principal == "Spirit"
                && order.instruction == purchase.instruction_id
                && order.step.recipient == purchase.supplier,
            "identity order does not cover this offer"
        );
        Ok(self.work.state() == State::Completed
            && self.work.access_removed()
            && !self.expected_receipt.trim().is_empty()
            && self.work.receipts().len() == 1
            && self.work.receipts()[0] == self.expected_receipt)
    }
}

#[derive(Default, Serialize)]
pub struct Circumstances {
    pub receipt_disputed: bool,
    pub verifier_failed: bool,
    pub express_ban: bool,
    pub ordinary_course_disputed: bool,
}

/// Assess the exact reserved offer. A discretionary reading is recorded by
/// the Office, separately from the open charter answer. Nothing is dispatched.
pub fn assess(
    evaluate: &Evaluator<'_>,
    book: &Book,
    p: &Purchase,
    identity: Option<Identity<'_>>,
    circumstances: &Circumstances,
    limits: &Restrictions,
) -> Result<Value> {
    let snapshot = book.report()?;
    let reserved = &snapshot["orders"][&p.instruction_id];
    let mut facts = offer(&snapshot, p)?;
    facts.requested_purchase = true;
    facts.identity_received = identity
        .as_ref()
        .map(|i| i.complete(p))
        .transpose()?
        .unwrap_or(false);
    facts.ordinary_course_disputed = circumstances.ordinary_course_disputed;
    facts.receipt_disputed = circumstances.receipt_disputed;
    facts.verifier_failed = circumstances.verifier_failed;
    facts.express_ban = circumstances.express_ban;
    let findings = facts.evaluate(evaluate)?;
    let exposure = p
        .amount_cents
        .checked_add(p.renewal_cents.context("unknown renewal")?)
        .context("exposure overflow")?;
    let impact = limits.impact(evaluate, Party::Manager, exposure)?;
    ensure!(snapshot == book.report()?, "mandate changed");
    Ok(json!({
        "facts":facts,"findings":findings,"request":p,"book":jcs::hash(&snapshot)?,
        "reserved":reserved["status"]=="reserved" && reserved["offer"]==serde_json::to_value(p)?,
        "order_digest":identity.as_ref().map(|i|i.order_digest),
        "restrictions":limits,"impact":impact,"s1":jcs::sha256(RULE.as_bytes()),
        "r1":jcs::sha256(redline::RULE.as_bytes()),"l4":super::PIN
    }))
}

/// At each independently verified writer cutoff, compare the narrower reservation
/// question with the mandate ledger. No acceptance or receipt is implied.
pub fn can_reserve(evaluate: &Evaluator<'_>, book: &Book, p: &Purchase) -> Result<bool> {
    let snapshot = book.report()?;
    ensure!(
        snapshot["orders"][&p.instruction_id].is_null(),
        "duplicate instruction"
    );
    offer(&snapshot, p)?.ask(evaluate, "canReserve")
}

/// Evaluate the narrow administrative role without performing an identity check.
pub fn identity(evaluate: &Evaluator<'_>, guarantee: bool) -> Result<BTreeSet<&'static str>> {
    Facts {
        administrative_role: true,
        requested_guarantee: guarantee,
        ..Facts::default()
    }
    .evaluate(evaluate)
}

/// Use a completed Trust replay at the matching cutoff. A bank result is
/// evidence about execution. Withdrawal leaves an accepted debt intact.
pub fn payment(evaluate: &Evaluator<'_>, book: &Book, view: &Value, p: &Purchase) -> Result<Value> {
    let claim = &view["claims"][&p.instruction_id];
    let snapshot = book.report()?;
    let order = &snapshot["orders"][&p.instruction_id];
    ensure!(
        order["offer"] == serde_json::to_value(p)?
            && claim["payee"] == p.supplier
            && claim["cents"] == p.amount_cents,
        "invoice mismatch"
    );
    let history = view["history"].as_array().context("trust history")?;
    let event = |status: &str| {
        history
            .iter()
            .any(|e| e["id"] == p.instruction_id && e["status"] == status)
    };
    let facts = Facts {
        accepted_invoice: order["status"] == "accepted",
        submitted: event("submitted"),
        queued_payment: event("reserved") && !event("submitted"),
        bank_receipt: claim["status"] == "settled"
            && claim["settlement_ref"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
        payment_withdrawal: view["payment_notice"]["action"] == "withdraw",
        ..Facts::default()
    };
    let findings = facts.evaluate(evaluate)?;
    let can_submit = facts.ask(evaluate, "canSubmit")?;
    ensure!(snapshot == book.report()?, "mandate changed");
    Ok(json!({"findings":findings,"offer":p,"evidence":facts,
        "before":jcs::hash(view)?,"can_submit":can_submit}))
}
