//! One closing invoice per order. This models a fee claim and
//! customer response only, with no connection to the trustee or payment system.
use super::*;

pub(super) struct Invoice {
    amount: u64,
    claim: String,
    _word_signature: SshSig,
    response: Option<(Review, SshSig)>,
}

#[derive(Serialize)]
pub enum Review {
    Approve,
    Dispute(String),
}

impl Work {
    pub fn claim(&self, amount: u64) -> Result<String> {
        jcs::hash(
            &json!({"closing_invoice":self.order.digest()?, "cents":amount,"receipts":self.receipts}),
        )
    }

    pub fn response(&self, review: &Review) -> Result<String> {
        let bill = self.invoice.as_ref().context("no invoice")?;
        jcs::hash(&json!({"claim":bill.claim, "response":review}))
    }
}

impl Queue {
    pub fn invoice(&mut self, id: &str, amount: u64, proof: SshSig) -> Result<()> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        ensure!(
            matches!(w.state, State::Completed | State::Stopped | State::Revoked)
                && w.invoice.is_none()
                && amount > 0,
            "no billable closing event"
        );
        let claim = w.claim(amount)?;
        self.agreement
            .word
            .verify(NAMESPACE, claim.as_bytes(), &proof)?;
        w.invoice = Some(Invoice {
            amount,
            claim,
            _word_signature: proof,
            response: None,
        });
        Ok(())
    }

    pub fn review(&mut self, id: &str, review: Review, signature: SshSig) -> Result<()> {
        let w = self.orders.get_mut(id).context("unknown order")?;
        let decision = w.response(&review)?;
        // Review belongs to the principal, even when Word has an accepted order.
        self.agreement
            .company
            .verify(NAMESPACE, decision.as_bytes(), &signature)?;
        let accrued = w.accrued_cents();
        let bill = w.invoice.as_mut().context("missing invoice")?;
        ensure!(bill.response.is_none(), "already reviewed");
        match &review {
            Review::Approve => ensure!(
                bill.amount == accrued,
                "fee does not match returned evidence"
            ),
            Review::Dispute(reason) => ensure!(!reason.trim().is_empty(), "explain the dispute"),
        }
        bill.response = Some((review, signature));
        Ok(())
    }
}

impl Invoice {
    pub(super) fn status(&self) -> &'static str {
        match &self.response {
            None => "unreviewed",
            Some((Review::Approve, _)) => "approved",
            Some((Review::Dispute(_), _)) => "disputed",
        }
    }
}
