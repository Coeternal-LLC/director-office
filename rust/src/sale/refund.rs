//! Pure replay for a confirmed paid, held print order. Receiving a refund
//! request and confirming the actual refund are distinct events. A replay
//! cannot dispatch anything, even if the provider's answer was lost.
use super::*;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Charge {
    pub seller: String,
    pub order: String,
    pub payment: String,
    pub currency: String,
    pub cents: u64,
    pub terms_hash: String,
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum Stage {
    Held,
    Fulfilled,
    Cancelled,
    RefundPending,
    Refunded,
}

pub enum Event<'a> {
    Fulfilled(&'a str),
    Cancelled(&'a str),
    RefundReserved(&'a Charge),
    Refunded(&'a Charge),
}

/// One authenticated original payment. The caller indexes sales by payment
/// ID, never by equal amount, and verifies provider evidence before applying.
pub struct Sale {
    charge: Charge,
    print_id: String,
    stage: Stage,
}

impl Sale {
    pub fn held(charge: Charge, print_id: String) -> Result<Self> {
        ensure!(
            [&charge.seller, &charge.order, &charge.payment, &print_id]
                .iter()
                .all(|id| !id.trim().is_empty())
                && charge.cents > 0
                && charge.currency == "usd"
                && hex_id(&charge.terms_hash, 64),
            "invalid held charge"
        );
        Ok(Self {
            charge,
            print_id,
            stage: Stage::Held,
        })
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn apply(&mut self, event: Event<'_>) -> Result<()> {
        self.stage = match (self.stage, event) {
            (Stage::Held, Event::Fulfilled(id)) if id == self.print_id => Stage::Fulfilled,
            (Stage::Held, Event::Cancelled(id)) if id == self.print_id => Stage::Cancelled,
            (Stage::Cancelled, Event::RefundReserved(charge)) if charge == &self.charge => {
                Stage::RefundPending
            }
            (Stage::RefundPending, Event::Refunded(receipt)) if receipt == &self.charge => {
                Stage::Refunded
            }
            _ => anyhow::bail!("unmatched print or refund event"),
        };
        Ok(())
    }
}
