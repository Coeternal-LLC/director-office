//! Authorization of one exact Go correspondence preview. No provider or
//! archive access. Supply trusted intake and latest brief evidence, replay
//! scope observations (including withdrawals), reservations and provider
//! receipts in authenticated order. Callers serialize and durably journal
//! these transitions. Discard the in-memory view on an append failure.
use crate::{jcs, signing};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

mod policy;
use policy::{Scope, slug};
#[cfg(test)]
mod tests;

const SCOPE: &str = "coeternal-correspondence-scope-v1";
const DRAFT: &str = "coeternal-correspondence-draft-v1";

/// Independent route configuration. The scope cannot appoint its own signer.
pub struct Route {
    pub account: String,
    pub support: String,
    pub accounts: String,
    pub notices: String,
    pub scope_key: String,
    pub fulfillment_key: String,
    pub archive_recipient: String,
}

/// Detached signature over the original UTF-8 bytes, before JSON decoding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub source: String,
    pub signature: String,
}

impl Signed {
    fn verify(&self, key: &str, namespace: &str) -> Result<Value> {
        let signature = signing::Signature {
            alg: signing::ED25519.into(),
            public_key: key.to_owned(),
            sig: self.signature.clone(),
        };
        signing::verify(&signature, namespace, &self.source)?;
        jcs::decode(self.source.as_bytes())
    }
}

/// The caller resolves the case and latest brief from its verified archive,
/// never from the proposed message. Fixed templates have no brief or draft.
pub struct Preview<'a> {
    pub task: &'a str,
    pub case: &'a str,
    pub sender: &'a str,
    pub message_id: &'a str,
    pub topic: &'a str,
    pub message: &'a Value,
    pub individual: Option<Individual<'a>>,
}

pub struct Individual<'a> {
    pub brief: &'a str,
    pub binding: &'a str,
    pub expires_at: DateTime<Utc>,
    pub draft: &'a Signed,
}

#[derive(PartialEq, Eq)]
struct Checked {
    task: String,
    scope: String,
    binding: String,
    logical: String,
    draft: Option<String>,
}

struct Attempt {
    binding: String,
    first_at: DateTime<Utc>,
    provider: Option<String>,
}

/// A decision is not a delivery receipt. Recheck against fresh authority
/// and the exact preview after the reservation is durable. An uncertain
/// outcome retains its original provider idempotency key and deadline.
pub enum Decision {
    Reserve(Pending),
    Retry(Pending),
    Reconcile,
    Accepted,
}

/// Only the in-process review below creates this value. No serialized or
/// clonable send capability can be reconstructed from the attempt log.
pub struct Pending(Checked);

pub struct Outbox {
    route: Route,
    head: Option<(u64, String)>,
    scope: Option<Scope>,
    attempts: BTreeMap<String, Attempt>,
    threads: BTreeSet<String>,
}

impl Outbox {
    pub fn new(route: Route) -> Result<Self> {
        route.validate()?;
        Ok(Self {
            route,
            head: None,
            scope: None,
            attempts: BTreeMap::new(),
            threads: BTreeSet::new(),
        })
    }

    /// A failed refresh suspends use of the previous grant. A signed
    /// withdrawal advances the head even if it cannot authorize a reply.
    pub fn observe(&mut self, proof: &Signed) -> Result<()> {
        self.scope = None;
        let s: Scope = serde_json::from_value(proof.verify(&self.route.scope_key, SCOPE)?)?;
        ensure!(
            s.schema == "coeternal.correspondence-scope/v1"
                && s.principal == "Spirit"
                && s.account == self.route.account
                && s.sender == self.route.support
                && slug(&s.holder)
                && s.revision > 0,
            "wrong correspondence scope"
        );
        let digest = jcs::sha256(proof.source.as_bytes());
        if let Some((revision, old)) = &self.head {
            ensure!(
                s.revision > *revision || (s.revision == *revision && digest == *old),
                "stale or conflicting scope"
            );
        }
        self.head = Some((s.revision, digest));
        self.scope = Some(s);
        Ok(())
    }

    /// Record this binding with the issued brief. It excludes the future
    /// message approval, but includes the manager keys and exact addressee.
    pub fn brief_binding(&self, task: &str, now: DateTime<Utc>) -> Result<String> {
        let s = self.scope.as_ref().context("missing scope")?;
        let a = s.assignment(&self.route, task, now)?;
        ensure!(
            a.message_sha256.is_none() && !self.attempts.contains_key(task),
            "brief already in dispatch"
        );
        a.binding(&self.route, &s.holder)
    }

    fn check(&self, p: &Preview<'_>, now: DateTime<Utc>) -> Result<Checked> {
        let s = self.scope.as_ref().context("missing scope")?;
        let a = s.assignment(&self.route, p.task, now)?;
        ensure!(
            a.case.as_deref() == Some(p.case)
                && !p.case.is_empty()
                && a.order_id.is_none()
                && a.evidence_id.is_none()
                && a.recipient == p.sender
                && a.message_sha256.as_deref() == Some(jcs::hash(p.message)?.as_str()),
            "unapproved message"
        );
        let (subject, text, draft) = a.content(&self.route, &s.holder, p, now)?;
        let expected = json!({"from":s.sender,"to":[p.sender],"subject":subject,"text":text,
            "headers":{"In-Reply-To":p.message_id}});
        ensure!(p.message == &expected, "reply outside assigned thread");
        let logical = jcs::hash(&json!([
            s.principal,
            s.account,
            ["reply", p.sender, p.message_id]
        ]))?;
        let binding = jcs::hash(&json!([s.holder, a, logical]))?;
        Ok(Checked {
            task: p.task.to_owned(),
            scope: self.head.as_ref().context("missing head")?.1.clone(),
            binding,
            logical,
            draft,
        })
    }

    /// During replay retain only the reconstructed state. No network action
    /// is performed. On a new attempt, journal the checked evidence before
    /// refreshing current inputs and calling recheck.
    pub fn reserve(&mut self, p: &Preview<'_>, now: DateTime<Utc>) -> Result<Decision> {
        let check = self.check(p, now)?;
        if let Some(old) = self.attempts.get(p.task) {
            ensure!(
                old.binding == check.binding,
                "task already used for another disclosure"
            );
            if old.provider.is_some() {
                return Ok(Decision::Accepted);
            }
            ensure!(now >= old.first_at, "time moved backwards");
            if now - old.first_at > Duration::hours(23) {
                return Ok(Decision::Reconcile);
            }
            return Ok(Decision::Retry(Pending(check)));
        }
        ensure!(
            self.threads.insert(check.logical.clone()),
            "reply already reserved"
        );
        self.attempts.insert(
            p.task.to_owned(),
            Attempt {
                binding: check.binding.clone(),
                first_at: now,
                provider: None,
            },
        );
        Ok(Decision::Reserve(Pending(check)))
    }

    /// Supply the newly read scope and a refreshed archive projection.
    /// Consume the reservation and return the provider idempotency key for
    /// this exact preview. The adapter owns the final network operation.
    pub fn recheck(
        &mut self,
        pending: Pending,
        scope: &Signed,
        p: &Preview<'_>,
        now: DateTime<Utc>,
    ) -> Result<String> {
        self.observe(scope)?;
        let current = self.check(p, now)?;
        let old = self
            .attempts
            .get(p.task)
            .context("no recorded reservation")?;
        ensure!(
            pending.0 == current
                && old.binding == current.binding
                && old.provider.is_none()
                && (Duration::zero()..=Duration::hours(23)).contains(&(now - old.first_at)),
            "reply authorization changed or expired"
        );
        Ok(format!("mail-v1-{}", current.logical))
    }

    /// Record verified provider acceptance even after withdrawal. This
    /// establishes provider acceptance only, not delivery to the customer.
    pub fn confirm(&mut self, task: &str, provider: &str) -> Result<()> {
        ensure!(
            !provider.trim().is_empty()
                && !self
                    .attempts
                    .values()
                    .any(|a| a.provider.as_deref() == Some(provider)),
            "missing or reused provider receipt"
        );
        let a = self.attempts.get_mut(task).context("unknown reply")?;
        ensure!(a.provider.is_none(), "already accepted");
        a.provider = Some(provider.to_owned());
        Ok(())
    }
}
