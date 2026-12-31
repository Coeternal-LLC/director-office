//! Synthetic issuers and a bank, isolated from trustee verification.
use super::*;

fn sign(signer: &SigningKey, role: &str, body: &impl Serialize) -> Result<Vec<u8>> {
    let signature: Signature = signer.try_sign(&payload(role, body)?)?;
    Ok(signature.to_vec())
}

fn ephemeral_key() -> Result<SigningKey> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut())?;
    Ok(SigningKey::from_slice(seed.as_ref())?)
}

pub(super) struct Issuers {
    member: SigningKey,
    spirit: SigningKey,
    system: SigningKey,
}

impl Issuers {
    pub(super) fn keys(&self) -> VerifierKeys {
        VerifierKeys {
            member: *self.member.verifying_key(),
            spirit: *self.spirit.verifying_key(),
        }
    }

    pub(super) fn deliver<T: Serialize>(&self, terms: T, received_at: u64) -> Result<Delivered<T>> {
        Ok(Delivered {
            member_decision: sign(&self.member, MEMBER, &terms)?,
            spirit_signature: sign(&self.spirit, COMPANY, &terms)?,
            terms,
            received_at,
        })
    }

    pub(super) fn message(&self, invoice: Invoice, issued_at: u64) -> Result<Message> {
        let instruction = Instruction {
            message_id: format!("msg-{}", invoice.id),
            system: "spirit-test-system".into(),
            version: 1,
            issued_at,
            invoice,
        };
        self.sign_message(instruction)
    }

    pub(super) fn sign_message(&self, instruction: Instruction) -> Result<Message> {
        Ok(Message {
            signature: sign(&self.system, PAYMENT, &instruction)?,
            instruction,
        })
    }
}

/// Owns a private temporary directory. Each step opens the trustee record
/// afresh, with bank receipts on a separate ledger. No production mode.
pub struct Simulation {
    dir: tempfile::TempDir,
    pub(super) issuer: Issuers,
    pub(super) now: u64,
}

impl Simulation {
    /// Fictional $100 funded USD account, one designated test supplier.
    pub fn new() -> Result<Self> {
        Self::for_payee("vendor.test", false)
    }

    pub(super) fn for_payee(payee: &str, related: bool) -> Result<Self> {
        let issuer = Issuers {
            member: ephemeral_key()?,
            spirit: ephemeral_key()?,
            system: ephemeral_key()?,
        };
        let trustee = Trustee {
            designation: issuer.deliver(
                Designation {
                    system: "spirit-test-system".into(),
                    version: 1,
                    verification_key: issuer
                        .system
                        .verifying_key()
                        .to_encoded_point(true)
                        .as_bytes()
                        .to_vec(),
                    effective: 1,
                    expires: 100,
                    limit_cents: 10_000,
                    currency: "USD".into(),
                    purpose: "fixed-term service".into(),
                },
                1,
            )?,
            direction: issuer.deliver(
                Direction {
                    version: 1,
                    payee: payee.into(),
                    destination: format!("test:{payee}"),
                    effective: 1,
                    expires: 100,
                    per_invoice_cents: 10_000,
                },
                1,
            )?,
            withdrawal: None,
            approvals: BTreeMap::new(),
            controls: Controls {
                verified_eligible: true,
                halt_or_compromise: false,
                held_cents: 0,
                revoked_cents: 0,
                opening_cents: 10_000,
                related_party: BTreeMap::from([(payee.to_owned(), related)]),
                disputed: Vec::new(),
            },
            release: revocation::Release::default(),
            claims: BTreeMap::new(),
            history: vec![],
        };
        let result = Self {
            dir: tempfile::tempdir()?,
            issuer,
            now: 2,
        };
        result.save(&trustee)?;
        checkpoint(&result.dir.path().join("bank.json"), &Bank::new())?;
        Ok(result)
    }

    #[cfg(test)]
    pub(super) fn directory(&self) -> &Path {
        self.dir.path()
    }

    pub(super) fn read(&self) -> Result<Trustee> {
        Ok(serde_json::from_slice(&fs::read(
            self.dir.path().join("trust.json"),
        )?)?)
    }

    pub(super) fn save(&self, trustee: &Trustee) -> Result<()> {
        checkpoint(&self.dir.path().join("trust.json"), trustee)
    }

    pub(super) fn bank(&self) -> Result<Bank> {
        Ok(serde_json::from_slice(&fs::read(
            self.dir.path().join("bank.json"),
        )?)?)
    }

    /// The invoice survives even if its payment never receives authority.
    pub fn record_invoice(&mut self, id: &str, payee: &str, cents: u64) -> Result<()> {
        let mut trustee = self.read()?;
        trustee.add(
            Invoice {
                principal: "Spirit".into(),
                id: id.into(),
                purpose: "fixed-term service".into(),
                payee: payee.into(),
                destination: format!("test:{payee}"),
                currency: "USD".into(),
                cents,
            },
            self.now,
        )?;
        self.save(&trustee)
    }

    pub fn queue(&mut self, id: &str) -> Result<()> {
        let mut trustee = self.read()?;
        let invoice = trustee
            .claims
            .get(id)
            .context("unknown obligation")?
            .invoice
            .clone();
        let message = self.issuer.message(invoice, self.now)?;
        trustee.queue(&self.issuer.keys(), message, self.now)?;
        self.save(&trustee)
    }

    pub fn withdraw(&mut self) -> Result<()> {
        let mut trustee = self.read()?;
        let notice = self.issuer.deliver(
            Withdrawal {
                withdraw_system: "spirit-test-system".into(),
                withdraw_version: 1,
            },
            self.now,
        )?;
        trustee.withdraw(&self.issuer.keys(), notice, self.now)?;
        self.save(&trustee)
    }

    /// Advance the synthetic clock. Times are ticks, not wall-clock values.
    pub fn advance_to(&mut self, tick: u64) -> Result<()> {
        ensure!(tick >= self.now, "clock moved backward");
        self.now = tick;
        Ok(())
    }

    /// Returns true for an observed settlement and false for a lost response.
    /// A missing receipt must never be treated as proof of non-payment.
    pub fn submit(&mut self, id: &str, lose_response: bool) -> Result<bool> {
        let mut trustee = self.read()?;
        let mut bank = self.bank()?;
        ensure!(!bank.contains_key(id), "bank already processed invoice");
        let instruction = trustee.submit(&self.issuer.keys(), id, self.now)?;
        self.save(&trustee)?; // durable intent before touching the simulated bank
        let receipt = Receipt {
            reference: format!("simulated-bank-{}", bank.len() + 1),
            message_id: instruction.message_id,
            invoice: instruction.invoice,
        };
        bank.insert(id.into(), receipt);
        checkpoint(&self.dir.path().join("bank.json"), &bank)?;
        if lose_response {
            trustee.record(id, Status::Unresolved, self.now);
        } else {
            trustee.reconcile(id, &bank, self.now)?;
        }
        self.save(&trustee)?;
        Ok(!lose_response)
    }

    pub fn reconcile(&mut self, id: &str) -> Result<()> {
        let mut trustee = self.read()?;
        trustee.reconcile(id, &self.bank()?, self.now)?;
        self.save(&trustee)
    }

    /// A private synthetic view. Omit signatures, destinations and keys.
    pub fn view(&self) -> Result<Value> {
        let trustee = self.read()?;
        let mut view = trustee.view();
        view["bank_debits"] = self.bank()?.len().into();
        if let Some(notice) = trustee.withdrawal {
            notice.check(&self.issuer.keys(), self.now)?;
        }
        Ok(view)
    }
}

pub fn demo() -> Result<Value> {
    demo_with_invoices("purchase-1", "purchase-2", "vendor.test", 6_000, 3_000)
}

/// Simulate two validated commercial invoices. The
/// payment authority derives independently from the fixture's designation.
pub fn demo_with_invoices(
    first_id: &str,
    second_id: &str,
    payee: &str,
    first_cents: u64,
    second_cents: u64,
) -> Result<Value> {
    let mut sim = Simulation::new()?;
    sim.record_invoice(first_id, payee, first_cents)?;
    sim.queue(first_id)?;
    sim.advance_to(3)?;
    let lost = !sim.submit(first_id, true)?;
    ensure!(
        lost && sim.read()?.claims[first_id].status == Status::Unresolved,
        "expected an unresolved transfer"
    );

    // The submitter and both in-memory ledgers were dropped on return.
    // Re-open from disk and match the bank receipt before any other payment.
    sim.advance_to(4)?;
    sim.reconcile(first_id)?;
    sim.record_invoice(second_id, payee, second_cents)?;
    sim.queue(second_id)?;
    sim.advance_to(5)?;
    sim.withdraw()?;
    ensure!(
        sim.submit(second_id, false).is_err(),
        "queued payment escaped withdrawal"
    );
    let trustee = sim.read()?;
    let bank = sim.bank()?;
    let first = &trustee.claims[first_id];
    let second = &trustee.claims[second_id];
    ensure!(
        bank.len() == 1 && first.status == Status::Settled && second.status == Status::Withdrawn,
        "unexpected final accounting"
    );
    Ok(json!({
        "principal": first.invoice.principal, "instruction_id": first_id,
        "payee": first.invoice.payee, "currency": first.invoice.currency,
        "settled_cents": first.invoice.cents, "settlement_ref": first.settlement_ref,
        "bank_debits": bank.len(), "response_lost": lost, "recovered": first.status == Status::Settled,
        "queued_id": second_id, "queued_status": second.status, "outstanding_cents": second.invoice.cents,
        "designation_active": trustee.withdrawal.is_none(), "history": trustee.history,
    }))
}
