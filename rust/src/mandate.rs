//! Purchasing mandate over one period, in USD cents. Replay consumes admitted
//! events only. The caller must establish the signed writer order, eligibility,
//! designation and completeness of the evidence independently.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

/// A proposed offer. An absent renewal bound means uncapped, never zero.
/// The bound includes all unavoidable future charges, including after cancellation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Purchase {
    pub instruction_id: String,
    pub principal: String,
    pub designation: u64,
    pub supplier: String,
    pub service: String,
    pub account: String,
    pub terms_ref: String,
    pub amount_cents: u64,
    pub renewal_cents: Option<u64>,
}

impl Purchase {
    #[cfg(test)]
    pub(crate) fn fixture(id: &str, amount_cents: u64) -> Self {
        Self {
            instruction_id: id.into(),
            principal: "Spirit".into(),
            designation: 1,
            supplier: "vendor.test".into(),
            service: "catalog".into(),
            account: "spirit-test".into(),
            terms_ref: "offer-v1".into(),
            amount_cents,
            renewal_cents: Some(0),
        }
    }

    fn exposure(&self) -> Result<u64> {
        ensure!(self.amount_cents > 0, "need a positive invoice amount");
        let renewals = self
            .renewal_cents
            .context("uncapped commitment, refer to Creator")?;
        self.amount_cents
            .checked_add(renewals)
            .context("commitment overflow")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Designation {
    version: u64,
    issuer: String,
    capacity: String,
    decision: String,
    transmission: String,
    receipt: String,
    registration: String,
    principal: String,
    software: String,
    model: String,
    activity: String,
    supplier: String,
    account: String,
    permitted_data: String,
    onward_delegation: bool,
    reporting: String,
    limit_cents: u64,
    review_at: u64,
    expires_at: u64,
}

impl Designation {
    #[cfg(test)]
    fn fixture(version: u64) -> Self {
        Self {
            version,
            issuer: "Creator".into(),
            capacity: "sole member of Spirit".into(),
            decision: format!("member-decision-{version}"),
            transmission: format!("creator-sent-{version}"),
            receipt: format!("spirit-received-{version}"),
            registration: format!("office-registration-{version}"),
            principal: "Spirit".into(),
            software: "simulated-purchaser".into(),
            model: format!("test/manager-{version}"),
            activity: "catalog".into(),
            supplier: "vendor.test".into(),
            account: "spirit-test".into(),
            permitted_data: "public catalog".into(),
            onward_delegation: false,
            reporting: "each instruction".into(),
            limit_cents: 10_000,
            review_at: 90,
            expires_at: 100,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.issuer == "Creator"
                && self.capacity == "sole member of Spirit"
                && self.principal == "Spirit",
            "Creator must act as Spirit's member for this purchase"
        );
        ensure!(
            !self.decision.trim().is_empty()
                && !self.transmission.trim().is_empty()
                && !self.receipt.trim().is_empty()
                && !self.registration.trim().is_empty(),
            "need Creator issuance, Spirit receipt and Office registration"
        );
        ensure!(
            [
                &self.supplier,
                &self.account,
                &self.activity,
                &self.software,
                &self.model,
                &self.permitted_data,
                &self.reporting
            ]
            .iter()
            .all(|s| !s.trim().is_empty()),
            "missing mandate terms"
        );
        Ok(())
    }

    fn check(&self, p: &Purchase, now: u64) -> Result<()> {
        self.validate()?;
        ensure!(p.principal == self.principal, "wrong principal");
        ensure!(
            now < self.expires_at && now < self.review_at,
            "expired or due for Creator review"
        );
        ensure!(self.version == p.designation, "stale agent designation");
        ensure!(
            self.activity == p.service && self.supplier == p.supplier && self.account == p.account,
            "service, supplier or account outside mandate, refer to Creator"
        );
        ensure!(
            !p.instruction_id.trim().is_empty() && !p.terms_ref.trim().is_empty(),
            "supplier terms and instruction ID required"
        );
        ensure!(
            p.exposure()? <= self.limit_cents,
            "price and renewals exceed mandate, refer to Creator"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Observe {
        now: u64,
        eligible: bool,
    },
    Reserve(Purchase),
    Accept(Purchase),
    Release(Purchase),
    Settle {
        order: Purchase,
        receipt: String,
    },
    Withdraw,
    Replace(Box<Designation>),
    AwaitRegistration {
        successor: Box<Designation>,
        issue_sha256: String,
    },
    RegisterReplacement {
        issue_sha256: String,
        receipt: String,
        registration: String,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Reserved,
    Released,
    Accepted,
    Settled(String),
}

#[derive(Serialize)]
struct Order {
    offer: Purchase,
    status: Status,
}

#[derive(Default, Serialize)]
struct Totals {
    reserved_cents: u64,
    outstanding_cents: u64,
    spent_cents: u64,
}

impl Totals {
    fn used(&self) -> u64 {
        self.reserved_cents + self.outstanding_cents + self.spent_cents
    }
}

enum Standing {
    Active,
    AwaitingRegistration {
        issue: String,
        successor: Box<Designation>,
    },
    Withdrawn,
}

struct Ledger {
    opening: Opening,
    grant: Designation,
    standing: Standing,
    now: u64,
    eligible: bool,
    // Access identifiers only. No credential material belongs in this ledger.
    access: BTreeSet<String>,
    revoked: BTreeSet<String>,
    orders: BTreeMap<String, Order>,
    history: Vec<Action>,
}

impl Ledger {
    // Reserve is the only transition increasing exposure, and checks the full
    // total under the same lock. Replaying events also enforces this invariant.
    fn totals(&self) -> Totals {
        let mut t = Totals::default();
        for row in self.orders.values() {
            let p = &row.offer;
            let renewals = p.renewal_cents.expect("reserved offers are capped");
            match row.status {
                Status::Reserved => t.reserved_cents += p.amount_cents + renewals,
                Status::Released => (),
                Status::Accepted => t.outstanding_cents += p.amount_cents + renewals,
                Status::Settled(_) => {
                    t.spent_cents += p.amount_cents;
                    t.outstanding_cents += renewals;
                }
            }
        }
        t
    }

    fn check(&self, p: &Purchase) -> Result<()> {
        match self.standing {
            Standing::Active => (),
            Standing::AwaitingRegistration { .. } => {
                anyhow::bail!("replacement registration pending")
            }
            Standing::Withdrawn => anyhow::bail!("designation withdrawn"),
        }
        ensure!(
            self.eligible,
            "need current independent Office eligibility evidence"
        );
        self.grant.check(p, self.now)
    }

    fn pending(&mut self, p: &Purchase) -> Result<&mut Order> {
        let row = self
            .orders
            .get_mut(&p.instruction_id)
            .context("no reservation")?;
        ensure!(
            row.status == Status::Reserved,
            "instruction no longer pending"
        );
        ensure!(
            row.offer == *p,
            "terms changed, release and reserve a new instruction"
        );
        Ok(row)
    }

    fn retire(&mut self) {
        self.revoked.append(&mut self.access);
        for row in self.orders.values_mut() {
            if row.status == Status::Reserved {
                row.status = Status::Released;
            }
        }
    }

    fn check_successor(&self, grant: &Designation) -> Result<()> {
        ensure!(
            self.grant.version.checked_add(1) == Some(grant.version),
            "successor must be the next designation"
        );
        ensure!(
            self.grant.limit_cents == grant.limit_cents,
            "replacement cannot change the period limit"
        );
        grant.validate()
    }

    fn apply(&mut self, action: Action) -> Result<()> {
        match &action {
            Action::Observe { now, eligible } => {
                ensure!(*now >= self.now, "cannot turn back mandate time");
                self.now = *now;
                self.eligible = *eligible;
            }
            Action::Reserve(p) => {
                self.check(p)?;
                ensure!(
                    !self.orders.contains_key(&p.instruction_id),
                    "instruction already recorded"
                );
                ensure!(
                    p.exposure()? <= self.grant.limit_cents - self.totals().used(),
                    "aggregate spending and commitments exceed mandate, refer to Creator"
                );
                self.orders.insert(
                    p.instruction_id.clone(),
                    Order {
                        offer: p.clone(),
                        status: Status::Reserved,
                    },
                );
            }
            Action::Accept(p) => {
                // Exact offer comparison and recording the commitment are atomic.
                self.check(p)?;
                self.pending(p)?.status = Status::Accepted;
            }
            Action::Release(p) => {
                self.pending(p)?.status = Status::Released;
            }
            Action::Settle { order: p, receipt } => {
                // Reconciliation only. This does not release funds or need the
                // old agent's authority. Unknown results stay outstanding.
                ensure!(!receipt.trim().is_empty(), "missing settlement evidence");
                ensure!(
                    !self
                        .orders
                        .values()
                        .any(|row| matches!(&row.status,Status::Settled(r) if r==receipt)),
                    "duplicate settlement receipt"
                );
                let row = self
                    .orders
                    .get_mut(&p.instruction_id)
                    .context("unknown invoice")?;
                ensure!(
                    row.status == Status::Accepted && row.offer == *p,
                    "invoice must match an unpaid commitment"
                );
                row.status = Status::Settled(receipt.clone());
            }
            Action::Withdraw => {
                ensure!(
                    !matches!(self.standing, Standing::Withdrawn),
                    "designation withdrawn"
                );
                self.retire();
                self.standing = Standing::Withdrawn;
            }
            Action::Replace(grant) => {
                ensure!(
                    matches!(self.standing, Standing::Active),
                    "no active designation"
                );
                self.check_successor(grant)?;
                self.retire();
                self.grant = *grant.clone();
                self.eligible = false;
            }
            Action::AwaitRegistration {
                issue_sha256,
                successor,
            } => {
                self.check_successor(successor)?;
                ensure!(
                    !matches!(self.standing, Standing::Withdrawn),
                    "designation withdrawn"
                );
                // The caller admits decisions in authenticated Creator order.
                // A later issuance supersedes the one waiting for receipt.
                // A duplicate delivery cannot move the pending pointer back.
                ensure!(!self.history.iter().any(|action| {
                    matches!(action, Action::AwaitRegistration {issue_sha256: prior, ..} if prior == issue_sha256)
                }), "issuance already recorded");
                ensure!(
                    issue_sha256.len() == 64
                        && issue_sha256
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                    "missing or malformed issuance digest"
                );
                self.retire();
                self.standing = Standing::AwaitingRegistration {
                    issue: issue_sha256.clone(),
                    successor: successor.clone(),
                };
                // A successor needs its own eligibility observation.
                self.eligible = false;
            }
            Action::RegisterReplacement {
                issue_sha256,
                receipt,
                registration,
            } => {
                let Standing::AwaitingRegistration {
                    issue,
                    successor: grant,
                } = &self.standing
                else {
                    anyhow::bail!("no pending issuance")
                };
                ensure!(issue == issue_sha256, "no matching pending issuance");
                ensure!(
                    receipt == &grant.receipt && registration == &grant.registration,
                    "receipt and registration must name the successor"
                );
                ensure!(
                    self.eligible && self.now < grant.expires_at && self.now < grant.review_at,
                    "successor needs current eligibility and review"
                );
                self.grant = *grant.clone();
                self.standing = Standing::Active;
            }
        }
        self.history.push(action);
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Opening {
    grant: Designation,
    access: BTreeSet<String>,
}

/// Share a single book per mandate period across tasks.
pub struct Book(Mutex<Ledger>);

impl Book {
    /// Eligibility is initially unknown. Supply a current observation before reserving.
    pub fn open(grant: Designation, access: BTreeSet<String>) -> Result<Self> {
        grant.validate()?;
        Ok(Self(Mutex::new(Ledger {
            opening: Opening {
                grant: grant.clone(),
                access: access.clone(),
            },
            grant,
            standing: Standing::Active,
            now: 0,
            eligible: false,
            access,
            revoked: BTreeSet::new(),
            orders: BTreeMap::new(),
            history: Vec::new(),
        })))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Ledger>> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("mandate book unavailable"))
    }

    pub fn observe(&self, now: u64, eligible: bool) -> Result<()> {
        self.lock()?.apply(Action::Observe { now, eligible })
    }

    pub fn reserve(&self, p: &Purchase) -> Result<()> {
        self.lock()?.apply(Action::Reserve(p.clone()))
    }
    pub fn accept(&self, p: &Purchase) -> Result<()> {
        self.lock()?.apply(Action::Accept(p.clone()))
    }
    pub fn release(&self, p: &Purchase) -> Result<()> {
        self.lock()?.apply(Action::Release(p.clone()))
    }
    pub fn settle(&self, p: &Purchase, receipt: &str) -> Result<()> {
        self.lock()?.apply(Action::Settle {
            order: p.clone(),
            receipt: receipt.into(),
        })
    }
    /// Stop the old holder at recording. The caller must first establish
    /// the replacement decision, issuer and exact successor independently,
    /// in Creator order. A new issuance for that successor supersedes a
    /// pending one. Unseen or out-of-order decisions need external checks.
    pub fn await_registration(&self, issue_sha256: &str, successor: Designation) -> Result<()> {
        self.lock()?.apply(Action::AwaitRegistration {
            successor: Box::new(successor),
            issue_sha256: issue_sha256.into(),
        })
    }

    /// Receipt IDs bind the two observations. They cannot authenticate either
    /// writer. Supply them only after checking the signed records and heads.
    pub fn register_replacement(
        &self,
        issue_sha256: &str,
        receipt: &str,
        registration: &str,
    ) -> Result<()> {
        self.lock()?.apply(Action::RegisterReplacement {
            issue_sha256: issue_sha256.into(),
            receipt: receipt.into(),
            registration: registration.into(),
        })
    }

    /// Simultaneous issuance and registration still requires new eligibility evidence.
    pub fn replace(&self, grant: Designation) -> Result<()> {
        self.lock()?.apply(Action::Replace(Box::new(grant)))
    }
    pub fn withdraw(&self) -> Result<()> {
        self.lock()?.apply(Action::Withdraw)
    }

    /// Unsigned projections cannot independently establish the current log head.
    /// Use only after authenticating the opening and all subsequent evidence.
    pub fn checkpoint(&self) -> Result<Value> {
        let ledger = self.lock()?;
        Ok(json!({"schema":"mandate/v2","opening":ledger.opening,"events":ledger.history}))
    }

    pub fn restore(snapshot: &Value) -> Result<Self> {
        ensure!(
            snapshot["schema"] == "mandate/v2",
            "wrong checkpoint schema"
        );
        let opening: Opening = serde_json::from_value(snapshot["opening"].clone())?;
        let book = Self::open(opening.grant, opening.access)?;
        for action in serde_json::from_value::<Vec<Action>>(snapshot["events"].clone())? {
            book.lock()?.apply(action)?;
        }
        Ok(book)
    }

    pub fn report(&self) -> Result<Value> {
        let ledger = self.lock()?;
        let totals = ledger.totals();
        let mut out = json!({
            "designation":ledger.grant,
            "active":matches!(ledger.standing, Standing::Active),
            "eligible":ledger.eligible,
            "now":ledger.now,
            "limit_cents":ledger.grant.limit_cents,
            "remaining_cents":ledger.grant.limit_cents - totals.used(),
            "spent_cents":totals.spent_cents,
            "reserved_cents":totals.reserved_cents,
            "outstanding_cents":totals.outstanding_cents,
            "orders":ledger.orders,
            "active_access":ledger.access,
            "revoked_access":ledger.revoked
        });
        if let Standing::AwaitingRegistration { issue, .. } = &ledger.standing {
            out["pending_issue_sha256"] = json!(issue);
        }
        Ok(out)
    }
}

/// Private, read-only projections. They neither admit the evidence nor grant access.
/// An explicit kind keeps histories in disjoint domains.
pub fn inspect(args: Value) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum Query {
        Mandate {
            history: Value,
        },
        Trust {
            member: String,
            spirit: String,
            history: crate::trust::History,
        },
        Services {
            history: Value,
        },
    }
    let input_sha256 = crate::jcs::hash(&args)?;
    let report = match serde_json::from_value(args)? {
        Query::Mandate { history } => {
            let book = Book::restore(&history)?;
            ensure!(
                book.checkpoint()? == history,
                "noncanonical mandate history"
            );
            book.report()?
        }
        Query::Trust {
            member,
            spirit,
            history,
        } => {
            let keys =
                crate::trust::VerifierKeys::new(&hex::decode(member)?, &hex::decode(spirit)?)?;
            crate::trust::replay(&keys, history)?
        }
        Query::Services { history } => crate::services::inspect(history)?,
    };
    Ok(json!({"input_sha256":input_sha256, "read_only":true, "report":report}))
}
