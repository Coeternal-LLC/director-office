use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::{jcs, list, object, signing, str};

pub type Entry = Value;
pub const SCHEMA: &str = "coeternal.company.entry/v1";
pub const ANCHOR_ACTION: &str = "anchor log heads";
pub const ANCHOR_PREFIX: &str = "coeternal-anchor/v1:";
pub const FIELDS: &[&str] = &[
    "schema",
    "seq",
    "prev_entry_sha256",
    "time",
    "recorded_at",
    "kind",
    "operation",
    "action",
    "role",
    "system",
    "via",
    "amount",
    "outcome",
    "refers_to",
    "reference",
    "input",
    "output",
    "model_call",
    "evidence",
    "service",
    "entry_sha256",
    "signatures",
];
pub const OPERATIONS: &[&str] = &[
    "create",
    "update",
    "delete",
    "publish",
    "configure",
    "transfer",
    "pay",
    "share",
    "sign",
    "approve",
    "authenticate",
    "deploy",
    "build",
    "run",
    "read",
    "cancel",
    "decide",
    "attest",
];
const VOCAB: &[(&str, &[&str])] = &[
    ("kind", &["intent", "result", "attestation"]),
    ("operation", OPERATIONS),
    ("role", &["director", "manager", "auditor", "service"]),
    (
        "outcome",
        &["success", "failure", "pending", "unknown", "other"],
    ),
];

pub fn now() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S%.3f+00:00").to_string()
}

pub fn int(value: &Value) -> Option<usize> {
    let n = value.as_f64()?;
    (n.fract() == 0.0 && (0.0..=9_007_199_254_740_992.0).contains(&n)).then_some(n as usize)
}

pub fn relation(value: &Value) -> Option<&'static str> {
    Some(match str(value) {
        "corrects" => "corrected",
        "abandons" => "abandoned",
        "supersedes" => "superseded",
        "completes" => "completed",
        "reverts" => "reverted",
        "follows" => "followed",
        _ => return None,
    })
}

pub fn body_hash(entry: &Entry) -> Result<String> {
    let mut body = entry.clone();
    let fields = body.as_object_mut().context("entry is not a JSON object")?;
    fields.remove("entry_sha256");
    fields.remove("signatures");
    jcs::hash(&body)
}

pub fn seal(entry: &mut Entry, signer: Option<&signing::Signer>) -> Result<()> {
    let hash = body_hash(entry)?;
    let signatures = match signer {
        Some(signer) => serde_json::to_value(signer.sign(&hash, signing::NAMESPACE)?)?,
        None => json!([]),
    };
    entry["entry_sha256"] = hash.into();
    entry["signatures"] = signatures;
    Ok(())
}

pub fn check_fields(entry: &Entry) -> Vec<String> {
    let label = format!("seq {}", entry["seq"]);
    if entry["schema"] != SCHEMA {
        return vec![format!("{label}: schema is not {SCHEMA}")];
    }
    let mut problems = Vec::new();
    let seq = int(&entry["seq"]);
    if seq.is_none() {
        problems.push(format!("{label}: seq is not a whole number"));
    }
    let fields = entry
        .as_object()
        .expect("an entry with schema is an object");
    let missing: Vec<_> = FIELDS
        .iter()
        .filter(|field| !fields.contains_key(**field))
        .copied()
        .collect();
    let extra: Vec<_> = fields
        .keys()
        .map(String::as_str)
        .filter(|field| !FIELDS.contains(field))
        .collect();
    if !missing.is_empty() || !extra.is_empty() {
        problems.push(format!(
            "{label}: missing [{}] extra [{}]",
            missing.join(" "),
            extra.join(" ")
        ));
    }
    for &(field, allowed) in VOCAB {
        if !allowed.contains(&str(&entry[field])) {
            problems.push(format!(
                "{label}: {field}={} not in [{}]",
                entry[field],
                allowed.join(" ")
            ));
        }
    }
    let refers = &entry["refers_to"];
    if !refers.is_null()
        && (relation(&refers["relation"]).is_none()
            || !int(&refers["seq"])
                .zip(seq)
                .is_some_and(|(target, seq)| target < seq))
    {
        problems.push(format!("{label}: bad refers_to {refers}"));
    }
    if entry["kind"] == "result" && refers.is_null() {
        problems.push(format!("{label}: result without refers_to"));
    }
    problems
}

fn hash_matches(value: &Value, expected: &Value) -> bool {
    jcs::hash(value).is_ok_and(|hash| expected == &hash)
}

/// Check commitments whose evidence is contained in a single row. Run before
/// signing and during replay. This binds the quoted report data to the public
/// keys and accounts, without asserting that a TEE verified the quote.
pub fn verify_bindings(row: &Value) -> Result<()> {
    ensure!(row.is_object(), "entry is not an object");
    let call = &row["model_call"];
    if !call["request_body"].is_null() {
        ensure!(
            hash_matches(&call["request_body"], &call["request_sha256"]),
            "model request hash mismatch"
        );
    }
    if row["kind"] == "intent" && !row["input"].is_null() {
        ensure!(
            hash_matches(&row["input"], &row["reference"]),
            "intent reference is not the hash of its input"
        );
    }
    let ev = &row["evidence"];
    if !ev["quote_report_data"].is_null() {
        let bound = if ev["accounts"].is_null() {
            ev["signing_keys"].clone()
        } else {
            json!({"accounts":ev["accounts"],"signing_keys":ev["signing_keys"]})
        };
        ensure!(
            hash_matches(&bound, &ev["quote_report_data"]),
            "quote report data does not bind the signing keys and accounts"
        );
    }
    Ok(())
}

/// Successful anchor transactions refer to an earlier intent. Keep this
/// separate from the local bindings so no whole-chain copy is needed at append.
pub(crate) fn verify_anchor(row: &Entry, prefix: &[Entry]) -> Result<()> {
    if row["kind"] == "result" && row["action"] == ANCHOR_ACTION && row["outcome"] != "failure" {
        let intent = int(&row["refers_to"]["seq"]).and_then(|n| prefix.get(n));
        ensure!(
            intent.is_some_and(|intent| {
                row["output"]["data"]
                    == format!(
                        "0x{}{}",
                        hex::encode(ANCHOR_PREFIX),
                        str(&intent["reference"])
                    )
            }),
            "anchor transaction data does not carry its intent's record hash"
        );
    }
    Ok(())
}

pub fn verify_chain(entries: &[Entry], require_signatures: bool) -> Vec<String> {
    let mut problems = Vec::new();
    let mut prev = &Value::Null;
    let mut keys = BTreeSet::new();
    for (i, entry) in entries.iter().enumerate() {
        let label = format!("seq {}", entry["seq"]);
        problems.extend(check_fields(entry));
        match body_hash(entry) {
            Ok(hash) if entry["entry_sha256"] != hash => {
                problems.push(format!("{label}: hash mismatch"))
            }
            Err(error) => problems.push(format!("{label}: cannot hash: {error}")),
            Ok(_) => {}
        }
        if int(&entry["seq"]) != Some(i) || &entry["prev_entry_sha256"] != prev {
            problems.push(format!("{label}: broken chain"));
        }
        if let Err(error) = verify_bindings(entry) {
            problems.push(format!("{label}: {error}"));
        }
        if let Err(error) = verify_anchor(entry, &entries[..i]) {
            problems.push(format!("{label}: {error}"));
        }
        if require_signatures {
            // A later service identity cannot retroactively admit a signer.
            // Authenticity of the identity itself needs an external trust anchor.
            if entry["kind"] == "attestation"
                && entry["role"] == "service"
                && entry["outcome"] == "success"
                && !entry["evidence"]["signing_keys"].is_null()
            {
                keys = list(&entry["evidence"]["signing_keys"])
                    .iter()
                    .map(|key| (str(&key["alg"]), str(&key["public_key"])))
                    .collect();
            }
            let mut good = BTreeSet::new();
            for signed in list(&entry["signatures"]) {
                let alg = str(&signed["alg"]);
                let key = str(&signed["public_key"]);
                if !keys.contains(&(alg, key)) {
                    problems.push(format!("{label}: {alg} key not attested"));
                    continue;
                }
                let signature = signing::Signature {
                    alg: alg.into(),
                    public_key: key.into(),
                    sig: str(&signed["sig"]).into(),
                };
                if signing::verify(&signature, signing::NAMESPACE, str(&entry["entry_sha256"]))
                    .is_ok()
                {
                    good.insert(alg);
                } else {
                    problems.push(format!("{label}: {alg} signature invalid"));
                }
            }
            for alg in signing::ALGS {
                if !good.contains(alg) {
                    problems.push(format!("{label}: no valid {alg} signature"));
                }
            }
        }
        prev = &entry["entry_sha256"];
    }
    problems
}

pub fn parse(bytes: &[u8]) -> Result<Entry> {
    let value = jcs::decode(bytes)?;
    ensure!(value.is_object(), "entry is not a JSON object");
    Ok(value)
}

pub fn build(seq: usize, prev: Value, service: &Value, fields: Value) -> Entry {
    let mut entry: crate::Object = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.extend(object(json!({
        "schema":SCHEMA,"seq":seq,"prev_entry_sha256":prev,
        "time":now(),"recorded_at":now(),"service":service
    })));
    entry.extend(
        object(fields)
            .into_iter()
            .filter(|(key, value)| key != "time" || !value.is_null()),
    );
    Value::Object(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_bindings_are_checked_before_signing_and_at_replay() -> Result<()> {
        let request = json!({"prompt":"test"});
        let input = json!({"proposal":"read"});
        let bound = json!({"signing_keys":[{"alg":"test"}],"accounts":["one"]});
        let row = build(
            0,
            Value::Null,
            &json!({}),
            json!({
                "role":"director","operation":"decide","kind":"intent","outcome":"pending",
                "input":input,"reference":jcs::hash(&input)?,
                "model_call":{"request_body":request,"request_sha256":jcs::hash(&request)?},
                "evidence":{"accounts":bound["accounts"],"signing_keys":bound["signing_keys"],"quote_report_data":jcs::hash(&bound)?}
            }),
        );
        verify_bindings(&row)?;
        for field in ["input", "model_call", "evidence"] {
            let mut changed = row.clone();
            match field {
                "input" => changed["input"]["proposal"] = "write".into(),
                "model_call" => changed["model_call"]["request_body"]["prompt"] = "changed".into(),
                _ => changed["evidence"]["accounts"][0] = "two".into(),
            }
            assert!(verify_bindings(&changed).is_err());
            // A valid outer hash must not suppress an internal discrepancy.
            seal(&mut changed, None)?;
            assert_eq!(verify_chain(&[changed], false).len(), 1);
        }
        Ok(())
    }

    #[test]
    fn anchor_must_match_the_original_reference() {
        let prefix = [json!({"reference":"first"})];
        let mut result = json!({"kind":"result","action":ANCHOR_ACTION,"outcome":"success",
            "refers_to":{"seq":0},"output":{"data":"stale"}});
        assert!(verify_anchor(&result, &prefix).is_err());
        result["output"]["data"] = format!("0x{}first", hex::encode(ANCHOR_PREFIX)).into();
        assert!(verify_anchor(&result, &prefix).is_ok());
        assert!(verify_anchor(&result, &[]).is_err());
    }

    #[test]
    fn bad_input_binding_is_refused_before_any_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let core = crate::Core::fixture(&dir.path().join("data"), dir.path().join("charter"))?;
        let head = dir.path().join("data.checkpoint/head.json");
        let before = std::fs::read(&head)?;
        let mut fields = json!({
          "role":"service","system":"test","operation":"create","action":"fixture",
          "kind":"intent","outcome":"pending","input":{"id":"one"},"reference":"one"
        });
        {
            let _writer = core.lock.lock().unwrap();
            assert!(core.append_locked(fields.clone()).is_err());
            assert_eq!(core.store.len(), 1);
            assert_eq!(std::fs::read(&head)?, before);
            fields["reference"] = jcs::hash(&fields["input"])?.into();
            core.append_locked(fields)?;
        }
        assert_eq!(core.gateway_validate()?, 2);
        Ok(())
    }
}
