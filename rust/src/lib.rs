//! The single Office authority process. The application supplies proposals and evidence.
pub mod approval;
mod dstack;
pub mod entry;
pub mod jcs;
pub mod private;
pub mod signing;
mod store;
use serde_json::{Map, Value};

pub type Object = Map<String, Value>;

pub fn object(value: Value) -> Object {
    match value {
        Value::Object(object) => object,
        _ => panic!("expected an object constructed by this program"),
    }
}

pub fn str(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

pub fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub mod gateway;
mod ipc;
mod operations;
pub use ipc::serve;

use anyhow::{Context, Result, ensure};
use serde_json::json;
use signing::Signer;
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};
use store::Store;

pub struct Core {
    lock: Mutex<()>,
    store: Store,
    signer: Option<Signer>,
    charter: PathBuf,
    service: Value,
    guard: private::Guard,
    brake: Option<(PathBuf, String)>,
}

impl Core {
    fn keys(&self) -> Result<Value> {
        Ok(match &self.signer {
            Some(signer) => serde_json::to_value(signer.public_keys()?)?,
            None => Value::Null,
        })
    }

    fn append_locked(&self, fields: Value) -> Result<entry::Entry> {
        ensure!(fields.is_object(), "expected entry fields");
        let prev = self
            .store
            .last()
            .map(|e| e["entry_sha256"].clone())
            .unwrap_or_default();
        let mut row = entry::build(self.store.len(), prev, &self.service, fields);
        let (scrubbed, hits) = self.guard.clean(row);
        ensure!(hits == 0, "protected data");
        row = scrubbed;
        ensure!(entry::check_fields(&row).is_empty(), "invalid entry");
        entry::verify_bindings(&row)?;
        entry::seal(&mut row, self.signer.as_ref())?;
        self.store.append(row.clone())?;
        Ok(row)
    }

    // The Go application has screened these fields and may expect an exact position.
    // Reject a stale proposal before signing. Only the gateway can create its records.
    fn record(&self, mut fields: Value) -> Result<Value> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("writer unavailable"))?;
        let expected = entry::int(&fields["seq"]).context("position")?;
        let length = self.store.len();
        ensure!(
            fields["schema"] == entry::SCHEMA
                && fields["service"] == self.service
                && expected <= length,
            "changed writer state"
        );
        if expected == length {
            ensure!(
                fields["prev_entry_sha256"]
                    == self.store.last().unwrap_or_default()["entry_sha256"],
                "different history"
            );
        } else {
            // A lookup can complete while Go is screening a Manager record.
            // Keep the exact observed prefix. Only a receipt can intervene,
            // never a new decision, revocation, reservation or another proposal.
            let rows = self.store.checked_all()?;
            let prev = expected
                .checked_sub(1)
                .map(|i| &rows[i]["entry_sha256"])
                .unwrap_or(&Value::Null);
            ensure!(
                fields["role"] == "manager"
                    && matches!(str(&fields["kind"]), "intent" | "result")
                    && fields["operation"] != "decide"
                    && fields["prev_entry_sha256"] == *prev
                    && rows[expected..].iter().all(|r| r["role"] == "service"
                        && r["system"] == "gateway"
                        && r["kind"] == "attestation"
                        && r["action"] == "gateway receipt"
                        && r["outcome"] == "success"),
                "stale proposal"
            );
        }
        ensure!(fields["system"] != "operations", "reserved operation");
        if let Some(i) = entry::int(&fields["refers_to"]["seq"]) {
            let target = self.store.lines(i, 1).pop().context("unknown entry")?;
            let target = jcs::decode(&target)?;
            ensure!(
                target["system"] != "operations",
                "reserved operation completion"
            );
            ensure!(i < expected, "unobserved reference");
            if fields["refers_to"]["relation"] != "follows" {
                ensure!(target["action"] != "gateway request", "reserved completion");
            }
        }
        ensure!(
            (fields["system"] != "gateway"
                || (fields["role"] == "manager"
                    && matches!(str(&fields["kind"]), "intent" | "result")
                    && matches!(
                        str(&fields["action"]),
                        "manager tool: gateway_catalog" | "manager tool: gateway_draft"
                    )))
                && fields["action"] != "gateway request"
                && fields["action"] != "gateway receipt",
            "reserved record"
        );
        if fields["kind"] == "attestation"
            && (matches!(str(&fields["action"]), "service identity" | "boot")
                || !fields["evidence"]["signing_keys"].is_null())
        {
            ensure!(
                fields["evidence"]["signing_keys"] == self.keys()?,
                "wrong identity"
            );
        }
        self.check_calendar_result_locked(&fields)?;
        let obj = fields.as_object_mut().context("entry fields")?;
        for key in [
            "schema",
            "seq",
            "prev_entry_sha256",
            "recorded_at",
            "service",
            "entry_sha256",
            "signatures",
        ] {
            obj.remove(key);
        }
        self.append_locked(fields)
    }

    #[cfg(test)]
    fn fixture(dir: &Path, charter: PathBuf) -> Result<Self> {
        let state = dir.with_extension("checkpoint");
        let store = Store::open_writer(dir, Some(&state), None)?;
        let key = signing::load_or_create_slh(&dir.join("keys/test.slh"))?;
        let signer = Some(Signer::new(&[41; 32], key)?);
        let core = Self {
            brake: None,
            lock: Mutex::new(()),
            store,
            signer,
            charter,
            service: json!({"version":"fixture"}),
            guard: Default::default(),
        };
        core.append_locked(json!({"kind":"attestation","role":"service","operation":"attest","system":"company log",
            "via":"dstack","action":"service identity","outcome":"success","evidence":{"signing_keys":core.keys()?}}))?;
        Ok(core)
    }
}

pub mod l4;
pub mod mandate;
pub mod services;
pub mod trust;

pub mod calendar;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_manager_records_can_follow_a_racing_receipt() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let c = Core::fixture(&dir.path().join("data"), dir.path().join("charter"))?;
        let prefix = c.store.last().unwrap();
        let request = entry::build(
            1,
            prefix["entry_sha256"].clone(),
            &c.service,
            json!({
                "kind":"intent", "role":"manager", "operation":"read", "action":"manager tool: gateway_catalog",
                "system":"gateway", "outcome":"pending", "via":"test"
            }),
        );
        let receipt = c.append_locked(json!({
            "kind":"attestation","role":"service","system":"gateway","via":"caddy",
            "operation":"attest","action":"gateway receipt","outcome":"success"
        }))?;
        for (field, value) in [
            ("role", "director"),
            ("operation", "decide"),
            ("prev_entry_sha256", "wrong"),
            ("action", "gateway request"),
        ] {
            let mut changed = request.clone();
            changed[field] = value.into();
            assert!(c.record(changed).is_err());
        }
        let signed = c.record(request.clone())?;
        assert_eq!(signed["seq"], 2);
        assert_eq!(signed["prev_entry_sha256"], receipt["entry_sha256"]);
        assert!(c.record(request).is_err());
        assert_eq!(c.store.len(), 3);
        Ok(())
    }

    #[test]
    fn refusal_does_not_advance_the_signed_log() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let c = Core::fixture(&dir.path().join("data"), dir.path().join("charter"))?;
        let row = c.store.last().unwrap();
        for fields in [
            json!({"kind":"intent","role":"director","operation":"decide","action":"Director call","system":"model","outcome":"pending","input":{"v":1},"reference":"stale"}),
            json!({"kind":"attestation","role":"service","operation":"attest","action":"boot","system":"log","outcome":"success","evidence":{}}),
            json!({"kind":"attestation","role":"service","operation":"attest","action":"gateway receipt","system":"log","outcome":"success"}),
        ] {
            assert!(
                c.record(entry::build(
                    1,
                    row["entry_sha256"].clone(),
                    &c.service,
                    fields
                ))
                .is_err()
            );
        }
        assert_eq!(c.store.checked_all()?, [row]);
        Ok(())
    }
}
pub mod sale;
