//! Single-writer, single-signer gateway journal. The operator binds a public
//! route to its digest and authenticates the manager and supplier independently.
//! Only a fresh successful reservation permits a dispatch. No readback or
//! recovery method issues another reservation for a recorded operation ID.
use super::expiry::Expiry;

use crate::{
    Core, approval,
    entry::{self, Entry},
    jcs, str,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

const REQUEST: &str = "gateway request";
const RECEIPT: &str = "gateway receipt";
const GRANT: &str = "gateway_grant";
const REVOKE: &str = "gateway_revoke";

pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Structural checks only. The caller must separately authorize the public
/// fields for this route before letting them enter a Director request.
pub(super) fn check_proposal(p: &Value) -> Result<()> {
    if p["kind"] == REVOKE {
        ensure!(
            p.as_object().is_some_and(|m| m.len() == 2)
                && entry::int(&p["authorization_seq"]).is_some()
                && p["authorization_seq"].is_u64(),
            "bad gateway revocation"
        );
        return Ok(());
    }
    let fields = p.as_object().context("expected gateway proposal")?;
    ensure!(
        p["kind"] == GRANT
            && fields.len() == if fields.contains_key("body") { 8 } else { 7 }
            && fields.contains_key("body_sha256")
            && fields.contains_key("operation_id")
            && p["scope"].is_object()
            && p["scope_sha256"] == jcs::hash(&p["scope"])?
            && digest(str(&p["manager_sha256"]))
            && Expiry::read(p).is_ok(),
        "bad gateway grant"
    );
    if p["operation_id"].is_null() {
        ensure!(
            p["body_sha256"].is_null() && p["body"].is_null(),
            "read grant has a body"
        );
    } else {
        ensure!(
            digest(str(&p["operation_id"]))
                && p["body"].is_object()
                && p["body_sha256"] == jcs::hash(&p["body"])?,
            "bad gateway operation"
        );
    }
    Ok(())
}

fn completes(seq: usize) -> Value {
    json!({"seq":seq,"relation":"completes"})
}

// A subsequent retention cannot revive a grant from before replacement.
// A new delegation and approval are required even for identical terms.
fn replaced_since(rows: &[Entry], seq: usize) -> bool {
    rows.iter().skip(seq + 1).any(|row| {
        row["kind"] == "result"
            && row["role"] == "director"
            && row["outcome"] == "success"
            && approval::decision(row) == "replace"
            && entry::int(&row["refers_to"]["seq"])
                .and_then(|n| rows.get(n))
                .is_some_and(|intent| {
                    intent["kind"] == "intent"
                        && intent["role"] == "director"
                        && intent["input"]["request"]["context"]["review_of"].is_object()
                })
    })
}

fn unambiguous(result: &Entry) -> bool {
    str(&result["output"]["content"])
        .lines()
        .filter(|line| {
            line.trim()
                .trim_matches(['*', '`'])
                .trim()
                .starts_with("DECISION:")
        })
        .count()
        == 1
}

// A correction or a second answer cannot silently revive or replace a grant.
// Mere follow-up observations do not amend it.
fn unchanged(rows: &[Entry], request: usize, decision: usize) -> bool {
    !rows.iter().enumerate().skip(request + 1).any(|(seq, row)| {
        let link = &row["refers_to"];
        seq != decision
            && (link["seq"] == request || link["seq"] == decision)
            && link["relation"] != "follows"
    })
}

fn current_grant<'a>(
    rows: &'a [Entry],
    seq: usize,
    kind: &str,
    charter: &str,
) -> Result<approval::Grant<'a>> {
    let grant =
        approval::find(rows, seq, kind).map_err(|_| anyhow::anyhow!("no gateway approval"))?;
    let request = &rows[grant.request_seq];
    let decision = &rows[seq];
    ensure!(
        request["operation"] == "decide"
            && decision["refers_to"] == completes(grant.request_seq)
            && unambiguous(decision)
            && unchanged(rows, grant.request_seq, seq)
            && request["input"]["charter"]["sha256"] == charter,
        "gateway approval changed"
    );
    Ok(grant)
}

/// What the transport receives once, after the last authority check.
/// The operation ID is borrowed from the evidence expected for this draft.
pub(super) enum Act<'a> {
    Catalog,
    Draft {
        operation_id: &'a str,
        body: Vec<u8>,
    },
}

pub(super) enum Outcome {
    Success {
        reply: Value,
        receipt_sha256: String,
    },
    Unknown,
    Withheld,
}

/// Only the terms necessary to verify a reply survive recovery. No request
/// bytes, token or permission to dispatch can be recovered from this type.
struct ReceiptTerms {
    account: String,
    operation_id: String,
    body_sha256: String,
}

impl ReceiptTerms {
    fn from_input(scope: &Value, input: &Value) -> Result<Self> {
        ensure!(
            scope["method"] == "POST"
                && scope["path"] == "/draft"
                && super::label(str(&scope["account"]))
                && input["scope_sha256"] == jcs::hash(scope)?
                && digest(str(&input["operation_id"]))
                && digest(str(&input["body_sha256"])),
            "unexpected draft scope or terms"
        );
        Ok(Self {
            account: str(&scope["account"]).to_owned(),
            operation_id: str(&input["operation_id"]).to_owned(),
            body_sha256: str(&input["body_sha256"]).to_owned(),
        })
    }

    fn confirm(&self, receipt: &Value) -> Result<String> {
        ensure!(
            receipt.as_object().is_some_and(|o| o.len() == 5)
                && receipt["operation_id"] == self.operation_id
                && receipt["account"] == self.account
                && receipt["body_sha256"] == self.body_sha256
                && receipt["status"] == "accepted"
                && super::label(str(&receipt["receipt_id"])),
            "unmatched supplier evidence"
        );
        jcs::hash(receipt)
    }
}

enum ReservedAct {
    Catalog,
    Draft { terms: ReceiptTerms, body: Vec<u8> },
}

/// A signed intent is durable evidence. Only this live, non-cloneable value
/// can authorize the transport to act. Dropping it leaves the intent spent.
#[must_use = "dropping the reservation leaves its intent unresolved"]
pub(super) struct Reservation<'a> {
    office: &'a Core,
    seq: usize,
    act: ReservedAct,
}

impl Reservation<'_> {
    pub(super) fn seq(&self) -> usize {
        self.seq
    }

    pub(super) fn dispatch(self, send: impl FnOnce(Act<'_>) -> Result<Value>) -> Outcome {
        // Recheck while locked, then release the writer before any I/O.
        let outcome = if self.office.gateway_current(self.seq).is_err() {
            Outcome::Withheld
        } else {
            let observed = match self.act {
                ReservedAct::Catalog => send(Act::Catalog).and_then(|reply| {
                    ensure!(reply.is_object(), "invalid catalog");
                    Ok(Outcome::Success {
                        receipt_sha256: jcs::hash(&reply)?,
                        reply,
                    })
                }),
                ReservedAct::Draft { terms, body } => send(Act::Draft {
                    operation_id: &terms.operation_id,
                    body,
                })
                .and_then(|reply| {
                    Ok(Outcome::Success {
                        receipt_sha256: terms.confirm(&reply)?,
                        reply,
                    })
                }),
            };
            observed.unwrap_or(Outcome::Unknown)
        };
        // A supplier reply alone cannot establish a recorded success. Once
        // admitted, an unrecordable result needs reconciliation.
        if self.office.gateway_result(self.seq, &outcome).is_err()
            && !matches!(outcome, Outcome::Withheld)
        {
            return Outcome::Unknown;
        }
        outcome
    }
}

pub(super) struct PendingReceipt<'a> {
    office: &'a Core,
    seq: usize,
    terms: ReceiptTerms,
}

impl PendingReceipt<'_> {
    pub(super) fn operation_id(&self) -> &str {
        &self.terms.operation_id
    }

    pub(super) fn confirm(self, receipt: &Value) -> Result<Entry> {
        let hash = self.terms.confirm(receipt)?;
        self.office
            .gateway_receipt(self.seq, &self.terms.operation_id, &hash)
    }
}

// Preserve both the original result and any later independent receipt.
struct Record<'a> {
    intent: &'a Entry,
    last: Option<&'a Entry>,
}

impl<'a> Record<'a> {
    fn find(rows: &'a [Entry], seq: usize) -> Result<Self> {
        let intent = rows.get(seq).context("gateway intent absent")?;
        ensure!(
            intent["action"] == REQUEST
                && intent["kind"] == "intent"
                && intent["role"] == "service"
                && intent["system"] == "gateway"
                && intent["outcome"] == "pending",
            "wrong gateway intent"
        );
        let mut last: Option<&Entry> = None;
        for row in &rows[seq + 1..] {
            if row["refers_to"]["seq"] != seq || row["refers_to"]["relation"] == "follows" {
                continue;
            }
            let result = row["kind"] == "result"
                && row["action"] == REQUEST
                && last.is_none()
                && matches!(str(&row["outcome"]), "success" | "unknown" | "failure");
            let receipt = row["kind"] == "attestation"
                && row["action"] == RECEIPT
                && row["outcome"] == "success"
                && last.is_none_or(|e| e["outcome"] == "unknown");
            ensure!(
                (result || receipt)
                    && row["role"] == "service"
                    && row["refers_to"]["relation"] == "completes"
                    && row["output"]["intent_sha256"] == intent["entry_sha256"]
                    && row["output"]["operation_id"] == intent["input"]["operation_id"],
                "conflicting gateway records"
            );
            last = Some(row);
        }
        Ok(Self { intent, last })
    }

    fn pending(&self) -> bool {
        self.last.is_none_or(|row| row["outcome"] == "unknown")
    }
}

impl Core {
    // Never bootstrap trust from whatever keys a mirror declares. This route
    // deliberately supports only the Office's current pair for the entire log.
    fn gateway_rows_locked(&self) -> Result<Vec<Entry>> {
        let keys = self
            .signer
            .as_ref()
            .context("gateway requires signing")?
            .public_keys()?;
        let rows = self.store.checked_all()?;
        ensure!(
            !rows.is_empty()
                && rows.iter().all(|row| {
                    row["signatures"].as_array().is_some_and(|sigs| {
                        sigs.len() == keys.len()
                            && keys.iter().all(|key| {
                                sigs.iter().any(|sig| {
                                    sig["alg"] == key.alg && sig["public_key"] == key.public_key
                                })
                            })
                    })
                })
                && entry::verify_chain(&rows, true).is_empty(),
            "invalid gateway history"
        );
        Ok(rows)
    }

    // The private store admits only our own seals after full startup
    // verification. Check its revision and poison bit on every use.
    // Other manager tools that rely on this same signed journal can check
    // the Director's current delegation without enabling supplier access.
    pub(crate) fn manager_history_locked(&self) -> Result<(Vec<Entry>, approval::Parameters)> {
        let rows = self.store.checked_all()?;
        let params = approval::in_force(&rows)?.context("missing manager delegation")?;
        let charter = jcs::sha256(&fs::read(&self.charter)?);
        current_grant(&rows, params.seq, approval::PARAMETERS, &charter)?;
        ensure!(!replaced_since(&rows, params.seq), "manager replaced");
        Ok((rows, params))
    }

    pub(crate) fn gateway_validate(&self) -> Result<usize> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        Ok(self.gateway_rows_locked()?.len())
    }

    fn gateway_authorized(&self, rows: &[Entry], input: &Value) -> Result<()> {
        self.permit("")?;
        let seq = entry::int(&input["authorization_seq"]).context("missing approval")?;
        let charter = jcs::sha256(&fs::read(&self.charter)?);
        let grant = current_grant(rows, seq, GRANT, &charter)?;
        ensure!(
            input["authorization_sha256"] == rows[seq]["entry_sha256"],
            "gateway approval changed"
        );
        let p = grant.proposal;
        check_proposal(p)?;

        // The Director grants exact uses under an existing delegation. Even an
        // identical replacement is a different delegation requiring new grants.
        let params = approval::in_force(rows)?.context("missing gateway delegation")?;
        current_grant(rows, params.seq, approval::PARAMETERS, &charter)?;
        let tool = if p["operation_id"].is_null() {
            "gateway_catalog"
        } else {
            "gateway_draft"
        };
        let expected =
            json!({"scope_sha256":p["scope_sha256"],"manager_sha256":p["manager_sha256"]});
        ensure!(
            params.seq < grant.request_seq
                && !replaced_since(rows, params.seq)
                && params.tools.get(tool) == Some(&expected),
            "gateway delegation changed"
        );
        for key in [
            "scope_sha256",
            "manager_sha256",
            "body_sha256",
            "operation_id",
        ] {
            ensure!(input.get(key) == p.get(key), "gateway request mismatch");
        }
        // A withdrawal request without a single, successful refusal may be
        // missing its result after a crash. A fresh grant can supersede it.
        for (n, row) in rows.iter().enumerate().skip(seq + 1) {
            let p = &row["input"]["request"]["context"]["proposal"];
            if row["kind"] == "intent"
                && row["role"] == "director"
                && p["kind"] == REVOKE
                && p["authorization_seq"] == seq
            {
                let mut decisions = rows[n + 1..]
                    .iter()
                    .filter(|r| r["refers_to"] == completes(n));
                ensure!(
                    decisions.next().is_some_and(|r| r["role"] == "director"
                        && r["kind"] == "result"
                        && r["outcome"] == "success"
                        && approval::decision(r) == "refuse")
                        && decisions.next().is_none(),
                    "withdrawn or unresolved withdrawal"
                );
            }
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        ensure!(Expiry::read(p)?.active_at(now), "gateway approval expired");
        Ok(())
    }

    /// Authorization, replay check and durable intent form one Office critical
    /// section. An operation is spent even if appending a result later fails.
    pub(super) fn gateway_reserve(
        &self,
        authorization_seq: usize,
        scope: &Value,
        manager_sha256: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Reservation<'_>> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let grant = approval::find(&rows, authorization_seq, GRANT)?;
        let proposal = grant.proposal;
        let input = json!({"authorization_seq":authorization_seq,
            "authorization_sha256":rows[authorization_seq]["entry_sha256"],
            "scope_sha256":jcs::hash(scope)?,"manager_sha256":manager_sha256,
            "body_sha256":body.as_deref().map(jcs::sha256),"operation_id":proposal["operation_id"]});
        self.gateway_authorized(&rows, &input)?;
        let act = if let Some(body) = body {
            let terms = ReceiptTerms::from_input(scope, &input)?;
            super::check_draft_body(&terms.account, &proposal["body"])?;
            ensure!(
                body == jcs::encode(&proposal["body"])?,
                "send exact canonical bytes"
            );
            ensure!(
                !rows.iter().any(|e| e["kind"] == "intent"
                    && e["action"] == REQUEST
                    && e["input"]["operation_id"] == terms.operation_id),
                "gateway operation already reserved"
            );
            ReservedAct::Draft { terms, body }
        } else {
            ensure!(
                scope["method"] == "GET"
                    && scope["path"] == "/catalog"
                    && super::label(str(&scope["account"]))
                    && proposal["operation_id"].is_null(),
                "unexpected catalog scope"
            );
            ReservedAct::Catalog
        };
        let intent = self.append_locked(
            json!({
                "kind":"intent","role":"service","system":"gateway","via":"caddy","action":REQUEST,
                "operation":match act { ReservedAct::Catalog => "read", ReservedAct::Draft { .. } => "create" },
                "outcome":"pending","input":input,"reference":jcs::hash(&input)?
            }),
        )?;
        ensure!(
            intent["input"] == input,
            "gateway intent changed during recording"
        );
        Ok(Reservation {
            office: self,
            seq: entry::int(&intent["seq"]).context("invalid intent")?,
            act,
        })
    }

    fn gateway_current(&self, intent_seq: usize) -> Result<()> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let record = Record::find(&rows, intent_seq)?;
        ensure!(record.last.is_none(), "gateway dispatch already recorded");
        self.gateway_authorized(&rows, &record.intent["input"])
    }

    /// Record what happened even if the approval has since ended.
    fn gateway_result(&self, intent_seq: usize, outcome: &Outcome) -> Result<Entry> {
        let (outcome, receipt_sha256) = match outcome {
            Outcome::Success { receipt_sha256, .. } => {
                ensure!(digest(receipt_sha256), "invalid response digest");
                ("success", Some(receipt_sha256))
            }
            Outcome::Unknown => ("unknown", None),
            Outcome::Withheld => ("failure", None),
        };
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let record = Record::find(&rows, intent_seq)?;
        ensure!(record.last.is_none(), "gateway result exists");
        let intent = record.intent;
        self.append_locked(json!({
            "kind":"result","role":"service","action":REQUEST,"system":"gateway","via":"caddy",
            "operation":intent["operation"],"outcome":outcome,"refers_to":completes(intent_seq),
            "output":{"intent_sha256":intent["entry_sha256"],"operation_id":intent["input"]["operation_id"],
                      "receipt_sha256":receipt_sha256}
        }))
    }

    /// Recoverable writes for this supplier only. Current in-flight operations
    /// are excluded until a signed unknown result or the next process startup.
    pub(super) fn gateway_outstanding(&self, scope: &str, boot: usize) -> Result<Vec<usize>> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let mut pending = std::collections::BTreeSet::new();
        for (n, row) in rows.iter().enumerate() {
            if row["kind"] == "intent"
                && row["action"] == REQUEST
                && row["input"]["scope_sha256"] == scope
                && digest(str(&row["input"]["operation_id"]))
            {
                if n < boot {
                    pending.insert(n);
                }
            } else if let Some(seq) = entry::int(&row["refers_to"]["seq"])
                && matches!(str(&row["action"]), REQUEST | RECEIPT)
            {
                if row["outcome"] == "unknown"
                    && seq < n
                    && rows[seq]["input"]["scope_sha256"] == scope
                    && digest(str(&rows[seq]["input"]["operation_id"]))
                {
                    pending.insert(seq);
                } else {
                    pending.remove(&seq);
                }
            }
        }
        Ok(pending.into_iter().collect())
    }

    /// Recovery can look up and check a receipt even after withdrawal.
    pub(super) fn gateway_pending(
        &self,
        intent_seq: usize,
        scope: &Value,
        boot: usize,
    ) -> Result<PendingReceipt<'_>> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let record = Record::find(&rows, intent_seq)?;
        // A live request without a result could still be dispatched. A
        // pre-boot intent cannot be dispatched from the recovered journal.
        ensure!(
            record.pending() && (intent_seq < boot || record.last.is_some()),
            "no pending gateway operation"
        );
        Ok(PendingReceipt {
            office: self,
            seq: intent_seq,
            terms: ReceiptTerms::from_input(scope, &record.intent["input"])?,
        })
    }

    fn gateway_receipt(
        &self,
        intent_seq: usize,
        operation_id: &str,
        receipt_sha256: &str,
    ) -> Result<Entry> {
        ensure!(
            digest(operation_id) && digest(receipt_sha256),
            "bad receipt identity"
        );
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Office unavailable"))?;
        let rows = self.store.checked_all()?;
        let record = Record::find(&rows, intent_seq)?;
        let intent = record.intent;
        ensure!(
            intent["input"]["operation_id"] == operation_id,
            "wrong receipt operation"
        );
        if let Some(last) = record.last
            && last["outcome"] == "success"
        {
            ensure!(
                last["output"]["receipt_sha256"] == receipt_sha256,
                "conflicting receipt"
            );
            return Ok(last.clone());
        }
        ensure!(record.pending(), "closed gateway operation");
        self.append_locked(json!({
            "kind":"attestation","role":"service","system":"gateway","via":"caddy",
            "operation":"attest","action":RECEIPT,"outcome":"success","refers_to":completes(intent_seq),
            "output":{"intent_sha256":intent["entry_sha256"],"operation_id":operation_id,
                      "receipt_sha256":receipt_sha256}
        }))
    }
}

#[cfg(test)]
mod tests;
