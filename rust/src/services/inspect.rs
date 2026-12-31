//! Wire adapter for replaying an admitted appointment, never for issuing one.
use super::*;
use serde::{Deserializer, de::Error};
use serde_json::Value;

pub(super) fn date<'de, D: Deserializer<'de>>(d: D) -> Result<Time, D::Error> {
    String::deserialize(d)?.parse().map_err(D::Error::custom)
}
pub(super) fn key<'de, D: Deserializer<'de>>(d: D) -> Result<PublicKey, D::Error> {
    PublicKey::from_openssh(&String::deserialize(d)?).map_err(D::Error::custom)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    agreement: Appointment,
    company_signature: String,
    word_signature: String,
    #[serde(deserialize_with = "date")]
    opened: Time,
    events: Vec<Event>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    #[serde(deserialize_with = "date")]
    at: Time,
    event: Action,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Action {
    Draft(Box<Order>),
    Writing {
        id: String,
        decision: String,
        signature: String,
    },
    Withdraw(String),
    Attempt {
        id: String,
        occurrence: String,
        channel: String,
        clear: bool,
        observed: Step,
        guarantee_requested: bool,
    },
    Receipt {
        id: String,
        occurrence: String,
        reference: String,
    },
    Invoice {
        id: String,
        cents: u64,
        signature: String,
    },
    Review {
        id: String,
        dispute: Option<String>,
        signature: String,
    },
    Exit(String),
    End,
}

pub(crate) fn inspect(history: Value) -> Result<Value> {
    let h: History = serde_json::from_value(history)?;
    let mut time = h.opened;
    let mut queue = Queue::open(
        h.agreement,
        SshSig::from_pem(&h.company_signature)?,
        SshSig::from_pem(&h.word_signature)?,
        time,
    )?;
    for Event { at, event } in h.events {
        ensure!(at >= time, "out of order history");
        time = at;
        match event {
            Action::Draft(order) => queue.draft(*order)?,
            Action::Writing {
                id,
                decision,
                signature,
            } => {
                let proof = Signed {
                    digest: queue.work(&id)?.writing(&decision, at)?,
                    at,
                    signature: SshSig::from_pem(&signature)?,
                };
                match decision.as_str() {
                    "authorize" => queue.authorize(&id, proof)?,
                    "accept" | "decline" => queue.respond(&id, decision == "accept", proof)?,
                    _ => anyhow::bail!("unknown decision"),
                }
            }
            Action::Withdraw(id) => queue.withdraw(&id)?,
            Action::Attempt {
                id,
                occurrence,
                channel,
                clear,
                observed,
                guarantee_requested,
            } => {
                queue.begin(
                    &id,
                    at,
                    Check {
                        at,
                        order_digest: occurrence,
                        channel,
                        clear,
                        observed,
                        guarantee_requested,
                    },
                )?;
            }
            Action::Receipt {
                id,
                occurrence,
                reference,
            } => queue.record_receipt(&id, &occurrence, reference)?,
            Action::Invoice {
                id,
                cents,
                signature,
            } => queue.invoice(&id, cents, SshSig::from_pem(&signature)?)?,
            Action::Review {
                id,
                dispute,
                signature,
            } => queue.review(
                &id,
                dispute.map(Review::Dispute).unwrap_or(Review::Approve),
                SshSig::from_pem(&signature)?,
            )?,
            Action::Exit(id) => queue.exit(&id)?,
            Action::End => queue.end(),
        }
    }
    let mut orders = BTreeMap::new();
    for (id, w) in queue.orders {
        orders.insert(
            id,
            json!({"state":w.state(),"order_sha256":w.order.digest()?,
            "evidence_count":w.receipts.len(),"accrued_cents":w.accrued_cents(),
            "access_removed":w.access_removed,"withdrawn":w.withdrawn,
            "invoice":w.invoice.as_ref().map(|i| i.status())}),
        );
    }
    Ok(json!({"orders":orders,"ended":queue.ended,"principal":queue.agreement.principal}))
}
