//! Check one independently established history from its opening, never from
//! caller-supplied claim balances, a purported status or an unsigned snapshot.
use super::*;
use revocation::{Instrument, Release, Report};

impl VerifierKeys {
    /// Supply the expected public keys independently of the history.
    pub fn new(member: &[u8], spirit: &[u8]) -> Result<Self> {
        let member = VerifyingKey::from_sec1_bytes(member)?;
        let spirit = VerifyingKey::from_sec1_bytes(spirit)?;
        ensure!(member != spirit, "separate signing roles required");
        Ok(Self { member, spirit })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    designation: Delivered<Designation>,
    direction: Delivered<Direction>,
    controls: Controls,
    events: Vec<Observation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    at: u64,
    event: EventKind,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum EventKind {
    Invoice(Invoice),
    Controls(Controls),
    Conflict(Delivered<ConflictApproval>),
    Queue(Message),
    Submit(String),
    Unresolved(String),
    Settle(Receipt),
    Withdraw(Delivered<Withdrawal>),
    Release(Delivered<Instrument>),
    Convert(String),
    ConversionReport(Report),
}

impl Trustee {
    fn observe(&mut self, keys: &VerifierKeys, observation: Observation) -> Result<()> {
        let now = observation.at;
        match observation.event {
            EventKind::Invoice(invoice) => self.add(invoice, now)?,
            EventKind::Controls(next) => {
                ensure!(
                    next.opening_cents == self.controls.opening_cents
                        && next.revoked_cents == self.controls.revoked_cents,
                    "controls cannot change opening property or undo a revocation"
                );
                self.controls = next;
            }
            EventKind::Conflict(approval) => {
                approval.check(keys, now)?;
                self.approvals
                    .insert(approval.terms.disclosed_claim.id.clone(), approval);
            }
            EventKind::Queue(message) => self.queue(keys, message, now)?,
            EventKind::Submit(id) => {
                self.submit(keys, &id, now)?;
            }
            EventKind::Unresolved(id) => {
                ensure!(
                    self.claims
                        .get(&id)
                        .is_some_and(|c| c.status == Status::Submitted),
                    "no submitted payment"
                );
                self.record(&id, Status::Unresolved, now);
            }
            EventKind::Settle(receipt) => {
                let id = receipt.invoice.id.clone();
                self.reconcile(&id, &Bank::from([(id.clone(), receipt)]), now)?;
            }
            EventKind::Withdraw(notice) => self.withdraw(keys, notice, now)?,
            EventKind::Release(record) => self.deliver_release(keys, record, now)?,
            EventKind::Convert(destination) => {
                self.conversion(keys, &destination, now)?;
            }
            EventKind::ConversionReport(report) => self.release.reconcile(report)?,
        }
        Ok(())
    }

    pub(super) fn view(&self) -> Value {
        let claims: BTreeMap<_, _> = self
            .claims
            .iter()
            .map(|(id, c)| {
                (
                    id,
                    json!({
                        "payee": c.invoice.payee, "cents": c.invoice.cents,
                        "status": c.status, "settlement_ref": c.settlement_ref,
                    }),
                )
            })
            .collect();
        let mut view = json!({
            "claims":claims,"history":self.history,
            "revoked_cents":self.controls.revoked_cents,
            "remaining_release_cents":self.release.due()
        });
        if let Some(notice) = &self.withdrawal {
            view["payment_notice"] = json!({
                "issuer":"Spirit", "action":"withdraw", "system":notice.terms.withdraw_system,
                "version":notice.terms.withdraw_version, "tick":notice.received_at
            });
        }
        view
    }
}

/// Produce an account of payments and outstanding claims, with no keys,
/// signatures or destination details. A valid history is not a send capability.
pub fn replay(keys: &VerifierKeys, history: History) -> Result<Value> {
    let History {
        designation,
        direction,
        controls,
        events,
    } = history;
    ensure!(
        controls.revoked_cents == 0,
        "revocation requires a delivered instrument"
    );
    let mut now = designation.received_at.max(direction.received_at);
    designation.check(keys, now)?;
    direction.check(keys, now)?;
    let system = VerifyingKey::from_sec1_bytes(&designation.terms.verification_key)?;
    ensure!(
        system != keys.spirit && system != keys.member,
        "separate payment key required"
    );
    let mut trustee = Trustee {
        designation,
        direction,
        controls,
        withdrawal: None,
        approvals: BTreeMap::new(),
        claims: BTreeMap::new(),
        history: vec![],
        release: Release::default(),
    };
    for event in events {
        ensure!(event.at >= now, "time moved backward");
        now = event.at;
        trustee.observe(keys, event)?;
    }
    Ok(trustee.view())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_requires_order_and_current_signatures_before_settlement() -> Result<()> {
        let mut sim = Simulation::new()?;
        let opening = sim.read()?;
        let keys = sim.issuer.keys();
        sim.record_invoice("one", "vendor.test", 550)?;
        sim.queue("one")?;
        let claim = sim.read()?.claims.remove("one").unwrap();
        sim.submit("one", true)?;
        let receipt = sim.bank()?.remove("one").unwrap();
        let mut history = json!({
            "designation":opening.designation,"direction":opening.direction,"controls":opening.controls,
            "events":[
                {"at":2, "event":{"invoice":claim.invoice}},
                {"at":2, "event":{"queue":claim.message}},
                {"at":3, "event":{"submit":"one"}},
                {"at":4, "event":{"unresolved":"one"}},
                {"at":5, "event":{"settle":receipt}},
            ]
        });
        let project = |history: &Value| replay(&keys, serde_json::from_value(history.clone())?);
        assert_eq!(project(&history)?["claims"]["one"]["status"], "settled");
        history["events"][4]["at"] = 3.into();
        assert!(project(&history).is_err());
        history["events"][4]["at"] = 5.into();
        history["designation"]["member_decision"] = json!([]);
        assert!(project(&history).is_err());
        Ok(())
    }
}
