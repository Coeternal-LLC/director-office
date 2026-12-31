//! Private retail ledger in the existing core. All writes share the same
//! writer lease, inventory, checked append and external checkpoint.
use super::*;
mod counter;
use crate::{Core, dstack::Dstack, store::Store, str};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

const ROW: &str = "coeternal-commerce-row-v1";
const CHANGE: &str = "coeternal-commerce-command-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: PathBuf,
    checkpoint: PathBuf,
    policy: PathBuf,
    pin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    name: String,
    public_origin: String,
    checkout_origin: String,
    control_origin: String,
    director_key: String,
    manager_key: String,
    writer_key: String,
    recipients: String,
    settlement_key: Option<String>,
    counter: Option<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Product {
    sku: String,
    kind: Kind,
    product_id: String,
    variant_id: Option<i64>,
    title: String,
    description: String,
    price_cents: u32,
    max_supply: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_until: Option<i64>,
    terms: String,
    picture: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Catalog {
        copy: String,
        products: Vec<Product>,
        until: i64,
    },
    Switch {
        open: bool,
    },
    Revoke {},
    Counter {
        open: bool,
        form_sha256: String,
    },
    Expire {
        order_id: String,
        receipt_sha256: String,
        evidence_sha256: String,
        observed_at: i64,
        unpaid_and_uncollectible: bool,
    },
    Record {
        order_id: String,
        outcome: Outcome,
        evidence_sha256: String,
    },
}

impl Change {
    fn withdrawal(&self) -> bool {
        matches!(
            self,
            Self::Revoke {} | Self::Switch { open: false } | Self::Counter { open: false, .. }
        )
    }
}

struct Listed {
    offer: Offer,
    description: String,
    picture: String,
}
#[derive(Default)]
struct Catalog {
    digest: String,
    copy: String,
    products: BTreeMap<String, Listed>,
    open: bool,
    until: i64,
}
struct State {
    book: Book,
    catalog: Catalog,
    revision: u64,
    last: i64,
    head: Value,
    poisoned: bool,
    payments: BTreeMap<String, String>,
    bound: BTreeSet<String>,
    withdrawals: BTreeSet<String>,
    counter: counter::Desk,
}

pub struct Commerce {
    config: Config,
    log: Store,
    writer: PrivateKey,
    director: PublicKey,
    manager: PublicKey,
    settlement: Option<PublicKey>,
    state: Mutex<State>,
}

fn key(s: &str) -> Result<PublicKey> {
    let k = PublicKey::from_openssh(s)?;
    ensure!(k.algorithm() == Algorithm::Ed25519, "Ed25519 required");
    Ok(k)
}
fn verify(k: &PublicKey, ns: &str, body: &Value, sig: &Value) -> Result<()> {
    k.verify(ns, &jcs::encode(body)?, &SshSig::from_pem(str(sig))?)?;
    Ok(())
}
fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn origin(s: &str) -> bool {
    reqwest::Url::parse(s).is_ok_and(|u| {
        u.scheme() == "https" && u.domain().is_some() && u.origin().ascii_serialization() == s
    })
}

impl Config {
    fn pinned(&self) -> Result<Vec<u8>> {
        let m = fs::symlink_metadata(&self.policy)?;
        ensure!(
            self.policy.is_absolute() && m.is_file() && m.len() <= 1 << 20,
            "invalid commerce policy"
        );
        let raw = fs::read(&self.policy)?;
        ensure!(jcs::sha256(&raw) == self.pin, "commerce policy changed");
        Ok(raw)
    }
}

impl Commerce {
    pub fn open(data: &Path, config: Value) -> Result<Self> {
        let cfg: Config = serde_json::from_value(config)?;
        let policy = jcs::decode(&cfg.pinned()?)?;
        let scope = jcs::hash(&policy)?;
        let p: Policy = serde_json::from_value(policy)?;
        let origins = [&p.public_origin, &p.checkout_origin, &p.control_origin];
        ensure!(
            origins.iter().all(|s| origin(s))
                && origins.into_iter().collect::<BTreeSet<_>>().len() == 3
                && !p.name.trim().is_empty()
                && p.name.len() <= 96
                && cfg.socket.is_absolute()
                && cfg.checkpoint.is_absolute(),
            "invalid store"
        );
        let director = key(&p.director_key)?;
        let manager = key(&p.manager_key)?;
        let seed =
            Dstack::new(&cfg.socket)?.key("coeternal/company/commerce/receipt/v1", "ed25519")?;
        let writer = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(seed.as_slice().try_into()?)),
            "",
        )?;
        let public = writer.public_key();
        ensure!(
            public.key_data() == key(&p.writer_key)?.key_data()
                && director.key_data() != manager.key_data()
                && director.key_data() != public.key_data()
                && manager.key_data() != public.key_data(),
            "wrong or overlapping commerce keys"
        );
        let settlement = p.settlement_key.as_deref().map(key).transpose()?;
        if let Some(k) = &settlement {
            ensure!(
                [public, &director, &manager]
                    .iter()
                    .all(|other| other.key_data() != k.key_data()),
                "overlapping settlement role"
            );
        }
        let book = Book::new(
            scope,
            public.clone(),
            private::Recipients::parse(&p.recipients)?,
        )?;
        let log = Store::open_writer(&data.join("commerce"), Some(&cfg.checkpoint), None)?;
        ensure!(
            !cfg.checkpoint
                .canonicalize()?
                .starts_with(data.canonicalize()?),
            "commerce checkpoint must be outside Office data"
        );
        let state = State {
            book,
            catalog: Catalog::default(),
            revision: 0,
            last: 0,
            head: Value::Null,
            poisoned: false,
            payments: BTreeMap::new(),
            bound: BTreeSet::new(),
            withdrawals: BTreeSet::new(),
            counter: counter::Desk::new(
                p.counter,
                &director,
                &manager,
                public,
                settlement.as_ref(),
                &origins,
            )?,
        };
        let this = Self {
            config: cfg,
            writer,
            director,
            manager,
            settlement,
            log,
            state: Mutex::new(state),
        };
        {
            let mut s = this
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("commerce unavailable"))?;
            for (seq, mut row) in this.log.checked_all()?.into_iter().enumerate() {
                let fields = row.as_object_mut().context("missing commerce row")?;
                let sig = fields
                    .remove("signature")
                    .context("missing writer signature")?;
                let hash = fields
                    .remove("entry_sha256")
                    .context("missing writer hash")?;
                ensure!(
                    row["seq"] == seq
                        && row["scope"] == s.book.scope
                        && row["previous"] == s.head
                        && hash == jcs::hash(&row)?,
                    "invalid commerce chain"
                );
                verify(this.writer.public_key(), ROW, &row, &sig)?;
                let at = row["at"].as_i64().context("missing time")?;
                ensure!(at >= s.last, "time regression");
                this.apply(&mut s, &row["event"], at)?;
                s.last = at;
                s.head = hash;
            }
        }
        Ok(this)
    }

    fn change(&self, s: &mut State, packet: &Value, at: i64) -> Result<()> {
        let body = &packet["body"];
        let keys = if matches!(str(&body["change"]["action"]), "catalog" | "expire") {
            3
        } else {
            2
        };
        ensure!(
            packet.as_object().is_some_and(|v| v.len() == keys)
                && body.as_object().is_some_and(|v| v.len() == 4),
            "unexpected command fields"
        );
        verify(&self.director, CHANGE, body, &packet["director"])?;
        let change: Change = serde_json::from_value(body["change"].clone())?;
        // A concurrent fulfillment must not veto an emergency closure. Such
        // a command can only narrow access and is consumed exactly once.
        let revision = body["revision"].as_u64().context("missing revision")?;
        let withdrawal = change.withdrawal().then(|| jcs::hash(body)).transpose()?;
        ensure!(
            body["scope"] == s.book.scope
                && (revision == s.revision || withdrawal.is_some() && revision < s.revision)
                && withdrawal
                    .as_ref()
                    .is_none_or(|digest| !s.withdrawals.contains(digest))
                && body["expires_at"].as_i64().is_some_and(|t| at < t),
            "wrong store, expired or replayed command"
        );
        match change {
            Change::Catalog {
                copy,
                products,
                until,
            } => {
                verify(&self.manager, CHANGE, body, &packet["manager"])?;
                ensure!(
                    until > at
                        && copy.len() <= 8192
                        && products.len() <= 100
                        && jcs::encode(body)?.len() <= 4 << 20,
                    "invalid catalog"
                );
                let mut catalog = Catalog {
                    digest: jcs::hash(body)?,
                    copy,
                    until,
                    ..Default::default()
                };
                let mut items = BTreeSet::new();
                for p in products {
                    let image = STANDARD.decode(&p.picture)?;
                    ensure!(
                        image.len() <= 1 << 20
                            && (image.starts_with(b"\x89PNG\r\n\x1a\n")
                                || image.starts_with(&[255, 216, 255]))
                            && slug(&p.sku)
                            && slug(&p.product_id)
                            && !p.title.trim().is_empty()
                            && p.title.len() <= 256
                            && p.description.len() <= 4096
                            && !p.terms.trim().is_empty()
                            && p.terms.len() <= 16000
                            && p.price_cents > 0
                            && p.max_supply > 0
                            && p.payment_until.is_none_or(|t| t >= until
                                && t <= 253402300799
                                && self.settlement.is_some())
                            && items.insert((p.kind, p.product_id.clone(), p.variant_id))
                            && match p.kind {
                                Kind::Certificate => p.variant_id.is_none(),
                                Kind::Print => p
                                    .variant_id
                                    .is_some_and(|v| (1..=9_007_199_254_740_991).contains(&v)),
                            },
                        "invalid or duplicate product"
                    );
                    let digest = jcs::hash(&json!([s.book.scope, s.revision, p]))?;
                    let offer = Offer {
                        scope: s.book.scope.clone(),
                        open: true,
                        expires_at: until,
                        payment_until: p.payment_until,
                        sku: p.sku.clone(),
                        offer_sha256: digest,
                        product_id: p.product_id,
                        variant_id: p.variant_id,
                        max_supply: p.max_supply,
                        title: p.title,
                        kind: p.kind,
                        price_cents: p.price_cents,
                        currency: Currency::Usd,
                        terms: p.terms,
                    };
                    ensure!(
                        catalog
                            .products
                            .insert(
                                p.sku,
                                Listed {
                                    offer,
                                    description: p.description,
                                    picture: p.picture
                                }
                            )
                            .is_none(),
                        "duplicate SKU"
                    );
                }
                // Replacing any terms closes intake until explicitly reopened.
                s.catalog = catalog;
            }
            Change::Switch { open } => {
                ensure!(!open || at < s.catalog.until, "expired grant");
                s.catalog.open = open;
            }
            Change::Revoke {} => {
                s.catalog = Catalog::default();
                s.counter.open = false;
            }
            Change::Counter { open, form_sha256 } => s.counter.toggle(open, &form_sha256, at)?,

            Change::Expire {
                order_id,
                receipt_sha256,
                evidence_sha256,
                observed_at,
                unpaid_and_uncollectible,
            } => {
                // A deadline is never sufficient. Require independent affirmative
                // finality for this specific receipt before returning inventory.
                verify(
                    self.settlement.as_ref().context("no verifier")?,
                    "coeternal-commerce-expiration-v1",
                    body,
                    &packet["settlement"],
                )?;
                let order = s.book.orders.get_mut(&order_id).context("missing order")?;
                let r = &order.accepted.receipt;
                ensure!(
                    !order.expired
                        && order.outcome.is_none()
                        && order.cancel.is_none()
                        && !s.payments.contains_key(&order_id)
                        && unpaid_and_uncollectible
                        && receipt_sha256 == jcs::hash(r)?
                        && hex_id(&evidence_sha256, 64)
                        && evidence_sha256 != "0".repeat(64)
                        && r["payment_until"]
                            .as_i64()
                            .is_some_and(|deadline| observed_at >= deadline)
                        && (at - 300..=at).contains(&observed_at),
                    "unconfirmed expiry"
                );
                let key = (
                    serde_json::from_value(r["kind"].clone())?,
                    str(&r["product_id"]).to_owned(),
                    r["variant_id"].as_i64(),
                );
                let n = s.book.sold.get_mut(&key).context("missing hold")?;
                *n = n.checked_sub(1).context("empty hold")?;
                order.expired = true;
            }
            Change::Record {
                order_id,
                outcome,
                evidence_sha256,
            } => s.book.fulfill(&order_id, outcome, &evidence_sha256)?,
        }
        if let Some(digest) = withdrawal {
            s.withdrawals.insert(digest);
        }
        s.revision += 1;
        Ok(())
    }

    fn apply(&self, s: &mut State, event: &Value, at: i64) -> Result<()> {
        if let Some(row) = event.get("counter") {
            return s.counter.apply(row, at, self.writer.public_key());
        }
        if let Some(row) = event.get("accepted") {
            let a: Accepted = serde_json::from_value(row.clone())?;
            let o = s.catalog.products.get(&a.sku).context("missing listing")?;
            ensure!(s.catalog.open, "closed");
            return s.book.record(a, &o.offer, at);
        }
        if let Some(id) = event["cancel"].as_str() {
            let order = s.book.orders.get_mut(id).context("unknown order")?;
            let provider = str(&event["provider"]);
            let confirmed = event["confirmed"]
                .as_bool()
                .context("no cancellation stage")?;
            ensure!(
                slug(provider)
                    && hex_id(str(&event["snapshot"]), 64)
                    && order.outcome.is_none()
                    && s.payments.contains_key(id)
                    && match &order.cancel {
                        None => !confirmed,
                        Some((expected, false)) => confirmed && expected == provider,
                        _ => false,
                    },
                "unmatched cancellation"
            );
            order.cancel = Some((provider.into(), confirmed));
            return Ok(());
        }
        if let Some(id) = event["bind"].as_str() {
            let evidence = &event["settlement"];
            let payment = self.payment(s, id, evidence, &event["proof"], at)?;
            ensure!(
                !s.payments.contains_key(id) && s.bound.insert(payment.to_owned()),
                "payment reused"
            );
            s.payments.insert(id.to_owned(), payment.to_owned());
            return Ok(());
        }
        self.change(s, &event["control"], at)
    }

    fn payment<'a>(
        &self,
        s: &State,
        id: &str,
        evidence: &'a Value,
        proof: &Value,
        at: i64,
    ) -> Result<&'a str> {
        let settlement = self.settlement.as_ref().context("no settlement verifier")?;
        verify(
            settlement,
            "coeternal-merchant-settlement-v1",
            evidence,
            proof,
        )?;
        let order = s.book.orders.get(id).context("unknown order")?;
        let receipt = &order.accepted.receipt;
        let payment = str(&evidence["payment_sha256"]);
        ensure!(
            order.outcome.is_none()
                && !order.expired
                && order.cancel.is_none()
                && receipt["kind"] == "print"
                && evidence.as_object().is_some_and(|v| v.len() == 9)
                && evidence["schema"] == "coeternal.settlement/v1"
                && evidence["seller"] == "Spirit"
                && evidence["receipt_sha256"] == jcs::hash(receipt)?
                && hex_id(payment, 64)
                && evidence["amount_cents"] == receipt["price_cents"]
                && evidence["currency"] == "USD"
                && evidence["settled"] == true
                && evidence["hold"] == false
                && evidence["observed_at"]
                    .as_i64()
                    .is_some_and(|t| (at - 300..=at).contains(&t)),
            "wrong or stale settlement"
        );
        Ok(payment)
    }

    // A delivery request includes the independently supplied private opening.
    // Neither an order number nor the service's signing key can recover it.
    fn delivery(&self, core: &Core, s: &mut State, a: &Value, at: i64) -> Result<Value> {
        let id = str(&a["order_id"]);
        let order = s.book.orders.get(id).context("unknown order")?;
        let receipt = &order.accepted.receipt;
        let opening = &a["opening"];
        private::check_opening(opening)?;
        ensure!(
            receipt["kind"] == "print"
                && !order.expired
                && opening["commitment"] == receipt["customer_commitment"]
                && (order.outcome.is_none() || a["effect"] == "inspect")
                && (order.cancel.is_none() || matches!(str(&a["effect"]), "inspect" | "cancelled")),
            "delivery unavailable"
        );
        let customer: Customer = serde_json::from_value(opening["value"].clone())?;
        customer.validate(Kind::Print)?;
        let Customer::Print { address_to, .. } = customer else {
            anyhow::bail!("wrong product")
        };
        let mut result = json!({"item":receipt["product_id"],"variant":receipt["variant_id"],"address":address_to,"receipt_sha256":jcs::hash(receipt)?});
        match str(&a["effect"]) {
            "place" | "release" => {
                let payment = self.payment(s, id, &a["settlement"], &a["proof"], at)?;
                if a["effect"] == "place" {
                    self.commit(
                        Some(core),
                        s,
                        json!({"bind":id,"settlement":a["settlement"],"proof":a["proof"]}),
                        at,
                    )?;
                } else {
                    ensure!(
                        s.payments.get(id).is_some_and(|p| p == payment),
                        "different settlement"
                    );
                }
            }
            "cancel" | "cancelled" => {
                self.commit(Some(core),s,json!({"cancel":id,"provider":a["provider"],"snapshot":a["snapshot"],"confirmed":a["effect"]=="cancelled"}),at)?;
            }
            "inspect" => {
                if let Some((provider, false)) = &order.cancel {
                    result["pending"] = json!(provider);
                }
            }
            "quote" => {}
            _ => anyhow::bail!("unsupported delivery effect"),
        }
        Ok(result)
    }

    fn commit(&self, core: Option<&Core>, s: &mut State, event: Value, at: i64) -> Result<()> {
        let mut row = json!({"scope":s.book.scope,"seq":self.log.len(),"previous":s.head,"at":at,"event":event});
        let hash = jcs::hash(&row)?;
        let sig = self
            .writer
            .sign(ROW, HashAlg::Sha512, &jcs::encode(&row)?)?
            .to_pem(LineEnding::LF)?;
        row["entry_sha256"] = json!(hash);
        row["signature"] = json!(sig);
        // Recheck after any expensive preparation, before changing state.
        if let Some(core) = core {
            self.permit(core)?;
        }
        self.apply(s, &row["event"], at)?;
        s.poisoned = true;
        self.log.append(row)?;
        s.head = json!(hash);
        s.last = at;
        s.poisoned = false;
        Ok(())
    }

    pub(crate) fn healthy(&self) -> bool {
        self.log.healthy() && self.state.lock().is_ok_and(|s| !s.poisoned)
    }

    fn permit(&self, core: &Core) -> Result<()> {
        core.permit("1.5")?;
        self.config.pinned()?;
        let mut marker = self.config.policy.as_os_str().to_owned();
        marker.push(".stop");
        ensure!(
            matches!(fs::symlink_metadata(marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "commerce stopped"
        );
        Ok(())
    }

    pub fn call(&self, core: &Core, a: &Value) -> Result<Value> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("commerce unavailable"))?;
        self.log.read_page(self.log.len(), 1, 1)?;
        let now = chrono::Utc::now().timestamp();
        ensure!(!s.poisoned && now >= s.last, "recovery required");
        let op = str(&a["op"]);
        match op {
            "lookup" if a["retry"].is_null() => {}
            "withdraw" => ensure!(
                serde_json::from_value::<Change>(a["packet"]["body"]["change"].clone())?
                    .withdrawal(),
                "withdrawal only"
            ),
            _ => self.permit(core)?,
        }
        match op {
            "counter" => self.counter(core, &mut s, a, now),
            "control" | "withdraw" => {
                self.commit(
                    (op != "withdraw").then_some(core),
                    &mut s,
                    json!({"control":a["packet"]}),
                    now,
                )?;
                Ok(json!({"revision":s.revision,"head":s.head}))
            }
            "catalog" => {
                let open = s.catalog.open && now < s.catalog.until;
                if open && a["known"] == s.catalog.digest {
                    let available: Vec<bool> = s
                        .catalog
                        .products
                        .values()
                        .map(|p| s.book.available(&p.offer, now).is_ok())
                        .collect();
                    return Ok(
                        json!({"open":true,"digest":s.catalog.digest,"available":available}),
                    );
                }
                let listings:Vec<Value>=s.catalog.products.values().filter(|_|open).map(|p|{
                    let o=&p.offer;
                    json!({"sku":o.sku,"OfferSHA256":o.offer_sha256,"ProductID":o.product_id,"VariantID":o.variant_id,
                        "title":o.title,"description":p.description,"kind":o.kind,"terms":o.terms,"picture":p.picture,
                        "MaxSupply":o.max_supply,"PriceCents":o.price_cents,"PaymentUntil":o.payment_until,"currency":o.currency,"available":s.book.available(o,now).is_ok()})
                }).collect();
                Ok(
                    json!({"open":open,"digest":s.catalog.digest,"copy":s.catalog.copy,"listings":listings}),
                )
            }
            "lookup" => {
                let retry: Option<Request> = serde_json::from_value(a["retry"].clone())?;
                Ok(s.book
                    .lookup(str(&a["token"]), retry.as_ref())?
                    .unwrap_or(Value::Null))
            }
            "accept" => {
                let q: Request = serde_json::from_value(a["request"].clone())?;
                if let Some(order) = s.book.lookup(&q.token, Some(&q))? {
                    return Ok(json!({"order":order,"created":false}));
                }
                ensure!(s.catalog.open, "closed");
                let item = s.catalog.products.get(&q.sku).context("missing listing")?;
                let accepted = s.book.prepare(&self.writer, &q, &item.offer, now)?;
                self.commit(Some(core), &mut s, json!({"accepted":accepted}), now)?;
                Ok(json!({"order":s.book.lookup(&q.token,None)?,"created":true}))
            }
            // An authenticated operator can only export sealed bytes. Opening
            // them requires the separately provisioned private recipient.
            "delivery" => self.delivery(core, &mut s, a, now),
            "receipt" => {
                let o = s
                    .book
                    .orders
                    .get(str(&a["order_id"]))
                    .context("unknown order")?;
                Ok(
                    json!({"receipt":o.accepted.receipt,"signature":o.accepted.signature,"sealed":o.accepted.sealed,"fulfilled":o.outcome.is_some()}),
                )
            }
            _ => anyhow::bail!("unsupported commerce request"),
        }
    }
}
