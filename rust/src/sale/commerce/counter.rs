//! One approved Spirit form. A buyer receives a portable signed copy.
//! A reservation is durable before Checkout. Only the fixed test charge
//! can be observed, and an existing request never initiates another charge.
use super::*;

const ACCEPT: &str = "coeternal-counter-test-acceptance-v1";

#[derive(Default)]
pub(super) struct Desk {
    pub open: bool,
    pin: String,
    packet: Value,
    records: BTreeMap<String, Value>,
    expired: usize,
}

impl Desk {
    pub fn new(
        packet: Option<Value>,
        director: &PublicKey,
        manager: &PublicKey,
        writer: &PublicKey,
        settlement: Option<&PublicKey>,
        origins: &[&String],
    ) -> Result<Self> {
        let Some(packet) = packet else {
            return Ok(Self::default());
        };
        let f = &packet["form"];
        let reviewer = key(str(&packet["reviewer_key"]))?;
        ensure!(
            [director, manager, writer]
                .into_iter()
                .chain(settlement)
                .all(|k| k.key_data() != reviewer.key_data()),
            "overlapping reviewer"
        );
        verify(
            director,
            "coeternal-counter-offer-v1",
            f,
            &packet["authority"],
        )?;
        verify(
            &reviewer,
            "coeternal-counter-review-v1",
            f,
            &packet["review"],
        )?;
        let origin_text = str(&f["origin"]);
        let amount = f["amount_cents"].as_u64().context("invalid price")?;
        let stripe = ["account", "price", "product"];
        ensure!(
            packet.as_object().is_some_and(|m| m.len() == 4)
                && f.as_object()
                    .is_some_and(|m| m.len() == 15 + usize::from(m.contains_key("reuse_expired")))
                && f.get("reuse_expired")
                    .is_none_or(|v| v == true && f["kind"] == "support")
                && origin(origin_text)
                && origin_text.ends_with(".test")
                && packet["reviewer_key"] == reviewer.to_openssh()?.trim()
                && !origins.iter().any(|v| *v == origin_text)
                && f["principal"] == "Spirit"
                && slug(str(&f["offer_id"]))
                && f["writer_key"] == writer.to_openssh()?.trim()
                && f["test_mode"] == true
                && hex_id(str(&f["review_sha256"]), 64)
                && !str(&f["title"]).trim().is_empty()
                && str(&f["title"]).len() <= 140
                && !str(&f["terms"]).trim().is_empty()
                && str(&f["terms"]).len() <= 16000
                && f["until"].is_i64()
                && f["max_count"]
                    .as_u64()
                    .is_some_and(|n| (1..=100000).contains(&n))
                && match str(&f["kind"]) {
                    "agreement" =>
                        amount == 0 && stripe.iter().all(|k| f.get(*k) == Some(&Value::Null)),
                    "support" =>
                        (50..=99_999_999).contains(&amount)
                            && stripe
                                .iter()
                                .zip(["acct_", "price_", "prod_"])
                                .all(|(k, p)| str(&f[*k]).strip_prefix(p).is_some_and(slug)),
                    _ => false,
                },
            "invalid counter offer"
        );
        Ok(Self {
            pin: jcs::hash(f)?,
            packet,
            ..Self::default()
        })
    }
    pub fn toggle(&mut self, open: bool, pin: &str, at: i64) -> Result<()> {
        ensure!(
            !pin.is_empty() && pin == self.pin && (!open || self.current(at)),
            "invalid form"
        );
        self.open = open;
        Ok(())
    }
    fn current(&self, at: i64) -> bool {
        self.packet["form"]["until"]
            .as_i64()
            .is_some_and(|until| at < until)
    }
    pub fn apply(&mut self, row: &Value, at: i64, writer: &PublicKey) -> Result<()> {
        let id = str(&row["id"]);
        ensure!(hex_id(id, 64), "invalid acceptance id");
        if let Some(body) = row.get("body") {
            ensure!(self.open && self.current(at), "counter closed");
            let f = &self.packet["form"];
            ensure!(
                body["id"] == id
                    && body["form_sha256"] == self.pin
                    && body["accepted_at"] == at
                    && hex_id(str(&body["customer_sha256"]), 64)
                    && self.records.len() - self.expired
                        < (f["max_count"].as_u64().unwrap_or(0) as usize)
                    && !self.records.contains_key(id),
                "invalid acceptance"
            );
            verify(writer, ACCEPT, body, &row["signature"])?;
            let stage = if f["kind"] == "agreement" {
                "agreed"
            } else {
                "reserved"
            };
            self.records.insert(
                id.into(),
                json!({
                "contract":{"body":body,"signature":row["signature"]},
                "stage":stage
                }),
            );
        } else {
            let f = &self.packet["form"];
            let session = str(&row["session"]);
            let payment = str(&row["payment"]);
            let next = str(&row["stage"]);
            ensure!(
                f["kind"] == "support"
                    && f["amount_cents"] == row["amount_cents"]
                    && f["account"] == row["account"]
                    && session.strip_prefix("cs_test_").is_some_and(slug)
                    && (if matches!(next, "open" | "expired") {
                        payment.is_empty()
                    } else {
                        payment.strip_prefix("pi_").is_some_and(slug)
                    })
                    && !self.records.iter().any(|(other, v)| other != id
                        && (v["session"] == session
                            || (!payment.is_empty() && v["payment"] == payment))),
                "incorrect checkout"
            );
            let record = self.records.get_mut(id).context("unreserved")?;
            let stage = str(&record["stage"]);
            ensure!(
                matches!(
                    (stage, next),
                    ("reserved", "open")
                        | (
                            "open",
                            "open" | "paid" | "refunded" | "disputed" | "expired"
                        )
                        | ("paid", "paid" | "refunded" | "disputed")
                ) && (stage == "reserved" || record["session"] == session)
                    && (stage != "paid" || record["payment"] == payment),
                "unexpected checkout transition"
            );
            if next == "expired" && f["reuse_expired"] == true {
                self.expired += 1;
            }
            record["session"] = json!(session);
            record["payment"] = json!(payment);
            record["stage"] = json!(next);
        }
        Ok(())
    }
}

impl Commerce {
    pub(super) fn counter(&self, core: &Core, s: &mut State, a: &Value, at: i64) -> Result<Value> {
        ensure!(
            !s.counter.pin.is_empty() && a["form_sha256"] == s.counter.pin,
            "counter closed"
        );
        match str(&a["action"]) {
            "fresh" => {
                ensure!(s.counter.open && s.counter.current(at), "counter closed");
                Ok(json!(true))
            }
            "reserve" => {
                let name = str(&a["name"]);
                let secret = str(&a["secret"]);
                ensure!(
                    a["agreed"] == true
                        && !name.is_empty()
                        && name.len() <= 120
                        && name == name.trim()
                        && !name.contains(char::is_control)
                        && hex_id(secret, 64)
                        && !secret.bytes().all(|c| c == b'0'),
                    "invalid acceptance"
                );
                let id = jcs::hash(&json!([s.counter.pin, secret]))?;
                let customer = jcs::hash(&json!({"name":name,"secret":secret}))?;
                let created = !s.counter.records.contains_key(&id);
                if created {
                    ensure!(s.counter.open && s.counter.current(at), "counter closed");
                    let body = json!({"form_sha256":s.counter.pin,"id":id,"customer_sha256":customer,"accepted_at":at});
                    let signature = self
                        .writer
                        .sign(ACCEPT, HashAlg::Sha512, &jcs::encode(&body)?)?
                        .to_pem(LineEnding::LF)?;
                    self.commit(
                        Some(core),
                        s,
                        json!({"counter":{"id":id,"body":body,"signature":signature}}),
                        at,
                    )?;
                }
                let row = &s.counter.records[&id];
                ensure!(
                    row["contract"]["body"]["customer_sha256"] == customer,
                    "wrong buyer"
                );
                let mut contract = row["contract"].clone();
                contract["offer"] = s.counter.packet.clone();
                Ok(json!({"id":id,"stage":row["stage"],"contract":contract,"created":created}))
            }
            "session" => {
                let row = s
                    .counter
                    .records
                    .get(str(&a["id"]))
                    .context("unknown acceptance")?;
                Ok(json!({"session":row["session"],"stage":row["stage"]}))
            }
            "observe" => {
                let row = &a["observation"];
                ensure!(
                    row.as_object().is_some_and(|m| m.len() == 6)
                        && row.get("body").is_none()
                        && row["payment"].is_string(),
                    "invalid observation"
                );
                let old = s
                    .counter
                    .records
                    .get(str(&row["id"]))
                    .context("unknown acceptance")?;
                if row["session"] != old["session"]
                    || row["payment"] != old["payment"]
                    || row["stage"] != old["stage"]
                {
                    self.commit(Some(core), s, json!({"counter":row}), at)?;
                }
                Ok(json!(true))
            }
            _ => anyhow::bail!("unknown counter request"),
        }
    }
}
