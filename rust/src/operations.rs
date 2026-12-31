//! One admission path for new provider operations. The public log commits to
//! private plans and findings by hash. Retain their originals for inspection.
use crate::{
    Core, entry, jcs,
    l4::{self, office},
    signing, str,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};

const DOMAIN: &str = "coeternal-operation-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    evaluator: PathBuf,
    reviewer: String,
    witness: String,
    rules: Vec<Rule>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    company: String,
    account: String,
    capability: String,
    operation: String,
    unit: String,
    ceiling: u64,
}

fn label(v: &str) -> bool {
    (1..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b))
}
fn hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Core {
    // Repeat the filesystem check at the writer, including the last
    // supplier check before dispatch. An unreadable signal is a stop.
    pub(crate) fn permit(&self, capability: &str) -> Result<()> {
        if let Some((path, pin)) = &self.brake {
            ensure!(
                path.is_absolute()
                    && fs::metadata(path)?.len() <= 1 << 20
                    && jcs::sha256(&fs::read(path)?) == *pin,
                "changed controls"
            );
            let mut marker = path.as_os_str().to_owned();
            marker.push(".stop");
            match fs::symlink_metadata(&marker) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure!(capability != "8.7"),
                Ok(m) if capability == "8.7" && m.is_file() && m.len() == 11 => {
                    ensure!(fs::read(marker)? == b"settlement\n")
                }
                _ => bail!("Office stopped"),
            }
        }
        Ok(())
    }
}

impl Settings {
    pub fn separate(&self, signer: &str) -> Result<()> {
        let reviewer = ssh_key::PublicKey::from_openssh(&self.reviewer)?;
        let witness = ssh_key::PublicKey::from_openssh(&self.witness)?;
        let writer = ssh_key::PublicKey::from_openssh(signer)?;
        ensure!(
            witness.algorithm() == ssh_key::Algorithm::Ed25519
                && reviewer.key_data() != witness.key_data()
                && reviewer.key_data() != writer.key_data()
                && witness.key_data() != writer.key_data(),
            "overlapping duties"
        );
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.evaluator.is_absolute() && !self.rules.is_empty(),
            "no evaluation policy"
        );
        ensure!(
            ssh_key::PublicKey::from_openssh(&self.reviewer)?.algorithm()
                == ssh_key::Algorithm::Ed25519
        );
        for (i, r) in self.rules.iter().enumerate() {
            for old in &self.rules[..i] {
                if old.company == r.company && old.account == r.account && old.unit == r.unit {
                    ensure!(
                        old.ceiling == r.ceiling,
                        "different ceilings for one account"
                    );
                    ensure!(
                        old.operation != r.operation || old.capability != r.capability,
                        "duplicate permission"
                    );
                }
            }
            ensure!(
                matches!(r.company.as_str(), "word" | "creator" | "spirit")
                    && label(&r.account)
                    && label(&r.operation)
                    && r.ceiling < 1 << 53
                    && ((r.ceiling == 0 && r.unit.is_empty()) || (r.ceiling > 0 && label(&r.unit)))
                    && !matches!(r.capability.as_str(), "3.4" | "3.9" | "10.4"),
                "invalid route"
            );
            ensure!(office::requirements(&r.capability)?.count() > 0);
        }
        Ok(())
    }

    fn signed<'a>(&self, a: &'a Value) -> Result<&'a Value> {
        let proof = &a["proof"];
        let sig = signing::Signature {
            alg: signing::ED25519.into(),
            public_key: if a["mode"] == "reconcile" {
                self.witness.clone()
            } else {
                self.reviewer.clone()
            },
            sig: str(&proof["signature"]).into(),
        };
        signing::verify(&sig, DOMAIN, &jcs::hash(&proof["body"])?)?;
        Ok(&proof["body"])
    }

    fn projection(&self, a: &Value, rows: &[Value]) -> Result<Value> {
        let p = &a["plan"];
        let mut routes = self.rules.iter().filter(|r| {
            p["Company"] == r.company
                && p["Account"] == r.account
                && p["Capability"] == r.capability
                && p["Operation"] == r.operation
                && p["Unit"] == r.unit
        });
        let r = routes.next().context("no matching authority")?;
        let mut amount = p["Amount"].as_u64().context("integer units required")?;
        ensure!(
            routes.next().is_none() && (amount == 0) == r.unit.is_empty(),
            "ambiguous route"
        );
        let plan = str(&p["Payload"]);
        ensure!(hash(plan), "no plan digest");
        let id = p["Key"].as_str().context("no identity")?;
        ensure!(hash(id), "invalid operation key");
        let account = jcs::sha256(r.account.as_bytes());
        let withheld: std::collections::HashSet<_> = rows
            .iter()
            .filter(|e| {
                e["system"] == "operations"
                    && e["action"] == "outcome"
                    && e["output"]["stage"] == "withheld"
            })
            .filter_map(|e| entry::int(&e["refers_to"]["seq"]))
            .collect();
        for row in rows
            .iter()
            .filter(|e| e["system"] == "operations" && e["kind"] == "intent")
        {
            if entry::int(&row["seq"]).is_some_and(|n| withheld.contains(&n)) {
                continue;
            }
            let old = &row["input"];
            ensure!(old["id"] != id, "already reserved");
            // An unresolved or failed send still consumes capacity. Changing
            // the operation name or renewing the policy does not reset it.
            if old["company"] == r.company
                && old["account_sha256"] == account
                && old["unit"] == r.unit
            {
                amount = amount
                    .checked_add(old["amount"].as_u64().context("invalid amount")?)
                    .context("amount overflow")?;
            }
        }
        ensure!(amount <= r.ceiling, "ceiling exceeded");
        Ok(
            json!({"id":id,"company":r.company,"account_sha256":account,"operation":r.operation,
              "amount":p["Amount"],"unit":r.unit,"capability":r.capability,"plan_sha256":jcs::hash(p)?}),
        )
    }

    fn propose(&self, core: &Core, a: &Value, rows: &[Value]) -> Result<Value> {
        let input = self.projection(a, rows)?;
        core.permit(str(&input["capability"]))?;
        let fields = json!({"kind":"intent","action":"reserve","system":"operations","role":"service",
            "operation":"run","via":"office","outcome":"pending","reference":jcs::hash(&input)?,"input":input});
        let head = str(&rows.last().context("no identity")?["entry_sha256"]).to_string();
        let challenge = office::Challenge::new(&fields, Some(head), &fs::read(&core.charter)?)?;
        Ok(
            json!({"binding":challenge,"capability":input["capability"],"fields":fields,"policy":jcs::hash(&json!(self))?}),
        )
    }

    pub fn execute(&self, core: &Core, a: &Value) -> Result<Value> {
        self.apply(core, a, &|program| l4::evaluate(&self.evaluator, program))
    }

    fn apply(&self, core: &Core, a: &Value, evaluator: &l4::Evaluator<'_>) -> Result<Value> {
        ensure!(core.signer.is_some(), "unsigned operation");
        let lock = || core.lock.lock().map_err(|_| anyhow::anyhow!("no writer"));
        let cmd = str(&a["mode"]);
        let _writer = lock()?;
        let rows = core.store.checked_all()?;
        if matches!(cmd, "prepare" | "reserve") {
            let proposal = self.propose(core, a, &rows)?;
            if cmd == "prepare" {
                return Ok(proposal);
            }
            drop(_writer);
            let body = self.signed(a)?;
            ensure!(
                body["proposal"] == proposal && hash(str(&body["sources_sha256"])),
                "unbound evidence"
            );
            let expires = body["expires"].as_i64().context("invalid expiry")?;
            let cutoff = body["cutoff"].as_i64().context("invalid cutoff")?;
            let valid = || {
                (cutoff..expires).contains(&Utc::now().timestamp())
                    && expires.saturating_sub(cutoff) <= 900
            };
            ensure!(valid(), "stale findings");
            let packet = office::Packet {
                binding: serde_json::from_value(proposal["binding"].clone())?,
                capability: str(&proposal["capability"]).into(),
                evidence: serde_json::from_value(body["evidence"].clone())?,
            };
            let mut row = proposal["fields"].clone();
            let (allowed, review) = office::check(
                evaluator,
                &row,
                proposal["binding"]["head"].as_str().map(String::from),
                &fs::read(&core.charter)?,
                Some(packet),
            )?;
            let _writer = lock()?;
            ensure!(
                valid() && self.propose(core, a, &core.store.checked_all()?)? == proposal,
                "changed evidence"
            );
            let evidence = json!({"authorization_sha256":jcs::hash(&a["proof"])?,"review_sha256":jcs::hash(&review)?,
                "rule_sha256":review["rule_sha256"],"report":review["review"],"stop":review["stop"],
                "edition":proposal["binding"]["edition"],"cutoff":cutoff,"expires":expires,
                "sources_sha256":body["sources_sha256"],"policy":proposal["policy"]});
            if !allowed {
                core.append_locked(json!({"kind":"attestation","action":"refusal","system":"operations","role":"service",
                    "operation":"attest","via":"office","outcome":"failure","input":row["input"],"evidence":evidence}))?;
                return Ok(json!({"permitted":false,"review":review}));
            }
            row["evidence"] = evidence;
            let committed = core.append_locked(row)?;
            return Ok(
                json!({"permitted":true,"expires":expires,"id":committed["input"]["id"],"review":review,"seq":committed["seq"]}),
            );
        }
        let seq = entry::int(&a["seq"]).context("missing reservation")?;
        let intent = rows.get(seq).context("missing reservation")?;
        ensure!(
            intent["system"] == "operations"
                && intent["action"] == "reserve"
                && intent["input"]["id"] == a["id"]
        );
        let follows = || {
            rows[seq + 1..]
                .iter()
                .filter(|r| r["system"] == "operations" && r["refers_to"]["seq"] == seq)
        };
        let digest = &a["receipt_sha256"];
        let (kind, action, relation, outcome) = match cmd {
            "check" | "cleanup" => {
                core.permit(str(&intent["input"]["capability"]))?;
                ensure!(
                    (if cmd == "cleanup" {
                        cleanup_allowed(&intent["input"], follows().next().is_some())
                    } else {
                        seq + 1 == rows.len()
                    }) && (intent["evidence"]["cutoff"].as_i64().context("cutoff")?
                        ..intent["evidence"]["expires"].as_i64().context("expiry")?)
                        .contains(&Utc::now().timestamp())
                        && intent["evidence"]["policy"] == jcs::hash(&json!(self))?
                        && intent["evidence"]["edition"] == jcs::sha256(&fs::read(&core.charter)?),
                    "changed authority"
                );
                return Ok(Value::Null);
            }
            "withhold" => {
                ensure!(digest.is_null() && follows().next().is_none());
                ("result", "outcome", "completes", "failure")
            }
            "finish" => {
                ensure!(follows().next().is_none(), "already recorded");
                let outcome = if digest.is_null() {
                    "unknown"
                } else {
                    ensure!(hash(str(digest)));
                    "success"
                };
                ("result", "outcome", "completes", outcome)
            }
            "reconcile" => {
                ensure!(hash(str(digest)) && !follows().any(|r| r["action"] == "receipt" || r["output"]["stage"]=="withheld"));
                let body = self.signed(a)?;
                ensure!(
                    body == &json!({"reservation":intent["entry_sha256"],"receipt_sha256":digest}),
                    "wrong receipt"
                );
                ("attestation", "receipt", "follows", "success")
            }
            _ => bail!("unknown operation"),
        };
        let (stage, proof) = if cmd == "reconcile" {
            ("independent_receipt", json!(jcs::hash(&a["proof"])?))
        } else if cmd == "withhold" {
            ("withheld", Value::Null)
        } else if digest.is_null() {
            ("unknown", Value::Null)
        } else {
            ("adapter_report", Value::Null)
        };
        let row=core.append_locked(json!({"role":"service","operation":"attest","via":"office","system":"operations",
            "kind":kind,"action":action,"outcome":outcome,"refers_to":{"seq":seq,"relation":relation},
            "output":{"id":a["id"],"receipt_sha256":digest,"stage":stage,"proof_sha256":proof}}))?;
        Ok(json!({"seq":row["seq"]}))
    }
}

// A still-open reservation can shed the specific access it just acquired
// despite unrelated appends. Go binds the method, target and readback.
fn cleanup_allowed(input: &Value, completed: bool) -> bool {
    !completed
        && input["company"] == "spirit"
        && matches!(
            (str(&input["capability"]), str(&input["operation"])),
            ("3.5", "checkout") | ("6.4", "siwe")
        )
}

#[test]
fn cleanup_scope() {
    for (cap, op) in [("3.5", "checkout"), ("6.4", "siwe")] {
        let mut input = json!({"company":"spirit","capability":cap,"operation":op});
        assert!(cleanup_allowed(&input, false));
        assert!(!cleanup_allowed(&input, true));
        input["operation"] = json!("issue-card");
        assert!(!cleanup_allowed(&input, false));
    }
    assert!(!cleanup_allowed(
        &json!({"company":"spirit","capability":"6.4","operation":"checkout"}),
        false
    ));
}
