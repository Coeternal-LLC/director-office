//! Single-unit storefront admission and replay. Bind a book to one store.
//! The custodian supplies an authenticated current offer and trusted clock,
//! serializes prepare / durable append / record, and replays only verified
//! rows at their original times. The receipt itself is independently signed.
//! Neither acceptance nor fulfillment is proof of payment.
use crate::{jcs, private};
use anyhow::{Context, Result, ensure};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use std::collections::BTreeMap;

mod commerce;
pub use commerce::Commerce;
mod request;
pub use request::{Address, Customer, Request};
#[cfg(test)]
mod refund;
#[cfg(test)]
mod tests;

const RECEIPT: &str = "coeternal-storefront-receipt-v1";

fn hex_id(text: &str, n: usize) -> bool {
    text.len() == n
        && text
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Certificate,
    Print,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Currency {
    Usd,
    TestUsdc,
}

/// Authority projection, never taken from a customer. Terms include the
/// currency-specific settlement notice displayed at the point of agreement.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub scope: String,
    pub open: bool,
    pub expires_at: i64,
    pub payment_until: Option<i64>,
    pub sku: String,
    pub offer_sha256: String,
    pub product_id: String,
    pub variant_id: Option<i64>,
    pub max_supply: u32,
    pub title: String,
    pub kind: Kind,
    pub price_cents: u32,
    pub currency: Currency,
    pub terms: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    sku: String,
    receipt: Value,
    signature: String,
    token_sha256: String,
    request_tag: String,
    sealed: String,
}

impl Accepted {
    /// For the private custodian only, after authenticated replay.
    pub fn open(&self, identity: &age::pq::Identity) -> Result<Customer> {
        let opening = private::open(self.sealed.as_bytes(), &[identity])?;
        private::check_opening(&opening)?;
        ensure!(
            opening["commitment"] == self.receipt["customer_commitment"],
            "wrong opening"
        );
        let customer: Customer = serde_json::from_value(opening["value"].clone())?;
        customer.validate(serde_json::from_value(self.receipt["kind"].clone())?)?;
        Ok(customer)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Shipped,
    Issued,
}

struct Order {
    accepted: Accepted,
    outcome: Option<Outcome>,
    cancel: Option<(String, bool)>,
    expired: bool,
}

type InventoryKey = (Kind, String, Option<i64>);

pub struct Book {
    scope: String,
    writer: PublicKey,
    recipients: private::Recipients,
    orders: BTreeMap<String, Order>,
    tokens: BTreeMap<String, String>,
    sold: BTreeMap<InventoryKey, u32>,
}

impl Book {
    pub fn new(scope: String, writer: PublicKey, recipients: private::Recipients) -> Result<Self> {
        ensure!(
            hex_id(&scope, 64) && writer.algorithm() == Algorithm::Ed25519,
            "invalid store"
        );
        Ok(Self {
            scope,
            writer,
            recipients,
            orders: BTreeMap::new(),
            tokens: BTreeMap::new(),
            sold: BTreeMap::new(),
        })
    }

    /// Resolve the private capability before consulting today's catalog.
    /// A retry also needs the original agreement, SKU, revision and customer.
    pub fn lookup(&self, token: &str, retry: Option<&Request>) -> Result<Option<Value>> {
        let marker = request::token_digest(token)?;
        if let Some(q) = retry {
            ensure!(q.token == token, "wrong retry capability");
        }
        let Some(id) = self.tokens.get(&marker) else {
            return Ok(None);
        };
        let order = self.orders.get(id).context("missing accepted order")?;
        let a = &order.accepted;
        if let Some(q) = retry {
            q.tag()?
                .verify_slice(&hex::decode(&a.request_tag)?)
                .map_err(|_| anyhow::anyhow!("changed checkout retry"))?;
        }
        let mut view = json!({"receipt":a.receipt, "signature":a.signature, "fulfilled":order.outcome.is_some()});
        if let Some((_, confirmed)) = &order.cancel {
            view["cancellation"] = json!(if *confirmed {
                "cancelled"
            } else {
                "cancellation pending"
            });
        }
        if order.expired {
            view["expired"] = json!(true);
        }
        Ok(Some(view))
    }

    fn available(&self, o: &Offer, at: i64) -> Result<InventoryKey> {
        let key = (o.kind, o.product_id.clone(), o.variant_id);
        ensure!(
            self.scope == o.scope
                && o.open
                && at >= 0
                && at < o.expires_at
                && o.payment_until.is_none_or(|t| at < t)
                && hex_id(&o.offer_sha256, 64)
                && !o.sku.is_empty()
                && !o.product_id.is_empty()
                && o.price_cents > 0
                && !o.title.trim().is_empty()
                && !o.terms.trim().is_empty()
                && self.sold.get(&key).copied().unwrap_or(0) < o.max_supply
                && match o.kind {
                    Kind::Print =>
                        o.currency == Currency::Usd
                            && o.variant_id
                                .is_some_and(|v| (1..=9_007_199_254_740_991).contains(&v)),
                    Kind::Certificate => o.variant_id.is_none(),
                },
            "store closed, invalid offer or no remaining supply"
        );
        Ok(key)
    }

    fn receipt(&self, o: &Offer, at: i64, id: &str, commitment: &str) -> Result<Value> {
        ensure!(
            hex_id(id, 32) && hex_id(commitment, 64),
            "invalid receipt identifiers"
        );
        let mut receipt = json!({"schema":"coeternal.storefront.receipt/v1", "scope":self.scope,
            "seller":"Spirit", "order_id":id, "kind":o.kind, "product_id":o.product_id,
            "variant_id":o.variant_id, "quantity":1, "price_cents":o.price_cents,
            "currency":o.currency, "title":o.title, "terms":o.terms, "offer_sha256":o.offer_sha256,
            "accepted_at":at, "customer_commitment":commitment});
        if let Some(t) = o.payment_until {
            receipt["payment_until"] = json!(t);
        }
        Ok(receipt)
    }

    /// Keep this private until its signed journal append succeeds. Only a
    /// newly committed order can initiate a test invoice, never a replay.
    pub fn prepare(
        &self,
        writer: &PrivateKey,
        q: &Request,
        o: &Offer,
        at: i64,
    ) -> Result<Accepted> {
        self.available(o, at)?;
        ensure!(
            writer.public_key().key_data() == self.writer.key_data()
                && q.agreed
                && q.sku == o.sku
                && q.offer_sha256 == o.offer_sha256,
            "writer, offer or agreement mismatch"
        );
        let token_sha256 = request::token_digest(&q.token)?;
        ensure!(!self.tokens.contains_key(&token_sha256), "used capability");
        q.customer.validate(o.kind)?;
        let (_, opening) = private::commit(json!(q.customer))?;
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        let id = hex::encode(bytes);
        let receipt = self.receipt(
            o,
            at,
            &id,
            opening["commitment"]
                .as_str()
                .context("missing commitment")?,
        )?;
        let signature = writer
            .sign(RECEIPT, HashAlg::Sha512, &jcs::encode(&receipt)?)?
            .to_pem(LineEnding::LF)?;
        Ok(Accepted {
            sku: q.sku.clone(),
            receipt,
            signature,
            token_sha256,
            request_tag: hex::encode(q.tag()?.finalize().into_bytes()),
            sealed: self.recipients.seal(&opening)?,
        })
    }

    /// Apply the same invariants on the write path and on restart. The
    /// authenticated journal also binds the sealed opening and request tag.
    pub fn record(&mut self, a: Accepted, o: &Offer, at: i64) -> Result<()> {
        let key = self.available(o, at)?;
        let id = a.receipt["order_id"]
            .as_str()
            .context("missing order ID")?
            .to_owned();
        let commitment = a.receipt["customer_commitment"]
            .as_str()
            .context("missing commitment")?;
        ensure!(
            a.sku == o.sku
                && a.receipt == self.receipt(o, at, &id, commitment)?
                && hex_id(&a.token_sha256, 64)
                && hex_id(&a.request_tag, 64)
                && !a.sealed.is_empty()
                && !self.orders.contains_key(&id)
                && !self.tokens.contains_key(&a.token_sha256),
            "invalid or duplicate order"
        );
        self.writer.verify(
            RECEIPT,
            &jcs::encode(&a.receipt)?,
            &SshSig::from_pem(&a.signature)?,
        )?;
        *self.sold.entry(key).or_default() += 1;
        self.tokens.insert(a.token_sha256.clone(), id.clone());
        self.orders.insert(
            id,
            Order {
                accepted: a,
                outcome: None,
                cancel: None,
                expired: false,
            },
        );
        Ok(())
    }

    /// Apply a verified fulfillment event. Test certificates are issued by
    /// the test shop and cannot be marked as issued by a USD status update.
    pub fn fulfill(&mut self, id: &str, outcome: Outcome, evidence_sha256: &str) -> Result<()> {
        let order = self.orders.get_mut(id).context("unknown order")?;
        let r = &order.accepted.receipt;
        ensure!(
            order.outcome.is_none()
                && !order.expired
                && order.cancel.is_none()
                && hex_id(evidence_sha256, 64)
                && r["currency"] == "USD"
                && matches!(
                    (r["kind"].as_str(), outcome),
                    (Some("print"), Outcome::Shipped) | (Some("certificate"), Outcome::Issued)
                ),
            "invalid or duplicate fulfillment"
        );
        order.outcome = Some(outcome);
        Ok(())
    }
}
