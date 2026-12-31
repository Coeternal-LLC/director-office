//! Compliance calendar for offline inspection and signed manager tools.
//! Dates and obligations come from supplied records. No external effects.
use std::collections::BTreeMap;

use crate::{approval, entry, str};
use anyhow::{Context, Result, bail, ensure};
use chrono::{Datelike, Days, Months, NaiveDate};
use serde_json::{Value, json};

mod manager;
#[cfg(test)]
mod tests;

const FIELDS: [&str; 10] = [
    "id",
    "entity",
    "title",
    "due",
    "repeat",
    "lead_days",
    "owner",
    "source",
    "proof",
    "notes",
];
const CALENDAR_ACTIONS: [&str; 5] = [
    "add_obligation",
    "update_obligation",
    "record_proof",
    "claim_evidence",
    "list_obligations",
];
fn valid_id(id: &str) -> bool {
    (3..=60).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn date(v: &Value) -> Result<NaiveDate> {
    let text = str(v);
    let d = text
        .parse::<NaiveDate>()
        .context("need a date in YYYY-MM-DD format")?;
    ensure!(
        d.year() > 0 && text.len() == 10 && d.to_string() == text,
        "date must be YYYY-MM-DD"
    );
    Ok(d)
}

// Match company-log/calendar_job.py and Go's AddDate. Always normalize
// relative to the original month, even if the previous occurrence rolled over.
fn shifted(first: NaiveDate, months: i32) -> Result<NaiveDate> {
    let start = first.with_day(1).context("invalid month")?;
    let delta = Months::new(months.unsigned_abs());
    let month = if months >= 0 {
        start.checked_add_months(delta)
    } else {
        start.checked_sub_months(delta)
    };
    month
        .and_then(|d| d.checked_add_days(Days::new(first.day0().into())))
        .filter(|d| (1..=9999).contains(&d.year()))
        .context("date outside calendar range")
}

fn normalize(fields: &Value, today: Option<NaiveDate>) -> Result<Value> {
    let mut o = fields.clone();
    let map = o.as_object_mut().context("expected an obligation object")?;
    ensure!(
        map.keys().all(|k| FIELDS.contains(&k.as_str())),
        "unknown obligation field"
    );
    map.entry("repeat").or_insert(json!("none"));
    map.entry("lead_days").or_insert(json!(30));
    map.entry("notes").or_insert(json!(""));
    ensure!(valid_id(str(&o["id"])), "invalid obligation id");
    ensure!(
        matches!(str(&o["entity"]), "word" | "creator" | "spirit"),
        "invalid entity"
    );
    ensure!(
        matches!(str(&o["owner"]), "word" | "manager"),
        "invalid owner"
    );
    ensure!(
        matches!(
            str(&o["repeat"]),
            "none" | "monthly" | "quarterly" | "yearly"
        ),
        "invalid repeat"
    );
    ensure!(
        matches!(o["lead_days"].as_u64(), Some(1..=180)),
        "lead_days must be 1 to 180"
    );
    for (k, min, max) in [
        ("title", 5, 160),
        ("source", 10, 500),
        ("proof", 5, 300),
        ("notes", 0, 1000),
    ] {
        let s = o[k]
            .as_str()
            .with_context(|| format!("missing or invalid {k}"))?;
        ensure!(
            (min..=max).contains(&s.trim().chars().count()),
            "{k} must have {min} to {max} characters"
        );
    }
    let due = date(&o["due"])?;
    if let Some(now) = today {
        ensure!(
            (shifted(now, -12)?..=shifted(now, 36)?).contains(&due),
            "due outside -1 to +3 year window"
        );
    }
    Ok(o)
}

#[derive(Clone, Copy)]
enum View {
    Offline,
    Manager,
}

struct Item {
    fields: Value,
    seeded: bool,
    retired: bool,
    proofs: Vec<Value>,
    claims: Vec<Value>,
    // A later edit that restores old terms must not reactivate old claims.
    current_claim_start: usize,
    changes: Vec<Value>,
}

impl Item {
    fn next(&self) -> Result<Option<NaiveDate>> {
        if self.retired {
            return Ok(None);
        }
        let cadence = match str(&self.fields["repeat"]) {
            "none" if !self.proofs.is_empty() => return Ok(None),
            "none" => 0,
            "monthly" => 1,
            "quarterly" => 3,
            "yearly" => 12,
            _ => bail!("invalid repeat"),
        };
        // record_proof accepts only the earliest open occurrence.
        let count = i32::try_from(self.proofs.len())?;
        shifted(
            date(&self.fields["due"])?,
            count.checked_mul(cadence).context("too many occurrences")?,
        )
        .map(Some)
    }

    fn row(&self, today: NaiveDate, view: View) -> Result<Value> {
        let mut row = self.fields.clone();
        row["origin"] = if self.seeded { "seed" } else { "manager" }.into();
        row["proofs"] = json!(self.proofs);
        let (earlier, current) = self.claims.split_at(self.current_claim_start);
        match view {
            View::Offline => {
                row["current_claims"] = json!(current);
                row["earlier_claims"] = json!(earlier);
                row["changes"] = json!(self.changes);
            }
            View::Manager => {
                row["current_claim_count"] = current.len().into();
                row["earlier_claim_count"] = earlier.len().into();
                if let Some(last) = current.last() {
                    row["latest_current_claim"] = last.clone();
                }
            }
        }
        row["status"] = if let Some(next) = self.next()? {
            let lead = row["lead_days"].as_u64().context("missing lead time")?;
            let left = (next - today).num_days();
            row["next_due"] = next.to_string().into();
            row["days_left"] = left.into();
            row["remind_on"] = next
                .checked_sub_days(Days::new(lead))
                .context("invalid reminder date")?
                .to_string()
                .into();
            if left < 0 {
                "overdue"
            } else if left <= lead as i64 {
                "due soon"
            } else {
                "upcoming"
            }
        } else if self.retired {
            "retired"
        } else {
            "done"
        }
        .into();
        Ok(row)
    }
}

#[derive(Default)]
pub struct Calendar {
    items: BTreeMap<String, Item>,
}

impl Calendar {
    pub fn from_seed(seed: &Value) -> Result<Self> {
        let mut cal = Self::default();
        for (i, o) in seed["obligations"]
            .as_array()
            .context("need an obligations array")?
            .iter()
            .enumerate()
        {
            cal.insert(o, None)
                .with_context(|| format!("invalid seed row {i} ({})", str(&o["id"])))?;
        }
        Ok(cal)
    }

    fn insert(&mut self, o: &Value, today: Option<NaiveDate>) -> Result<()> {
        ensure!(self.items.len() < 200, "calendar limit reached");
        let fields = normalize(o, today)?;
        let id = str(&fields["id"]);
        ensure!(!self.items.contains_key(id), "duplicate obligation {id}");
        self.items.insert(
            id.into(),
            Item {
                fields,
                seeded: today.is_none(),
                retired: false,
                proofs: vec![],
                claims: vec![],
                current_claim_start: 0,
                changes: vec![],
            },
        );
        Ok(())
    }

    /// Replay a trusted log prefix in order, taking the original operation
    /// date from each result. A proof may only refer to earlier evidence.
    /// Any invalid update or unsupported proof makes the replay incomplete
    /// and returns an error. Never infer closure by skipping a bad record.
    pub fn replay(seed: &Value, entries: &[Value]) -> Result<Self> {
        let mut cal = Self::from_seed(seed)?;
        for (seq, e) in entries.iter().enumerate() {
            ensure!(
                entry::int(&e["seq"]) == Some(seq),
                "noncontiguous calendar history at {seq}"
            );
            if e["kind"] != "result" || e["outcome"] != "success" || e["role"] != "manager" {
                continue;
            }
            let Some(action) = str(&e["action"]).strip_prefix(approval::TOOL_PREFIX) else {
                continue;
            };
            if !CALENDAR_ACTIONS.contains(&action) || action == "list_obligations" {
                continue;
            }
            let at = chrono::DateTime::parse_from_rfc3339(str(&e["time"]))?
                .to_utc()
                .date_naive();
            let out = &e["output"]["result"];
            let o = &out["obligation"];
            match action {
                "add_obligation" => cal.add_obligation(o, at),
                "record_proof" => cal.record_proof(&out["proof"], &entries[..seq]),
                "claim_evidence" => {
                    ensure!(out["status"] == "unverified", "unsupported evidence status");
                    cal.claim(&out["claim"], &entries[..seq])
                }
                "update_obligation" => {
                    let fields = o.as_object().context("missing obligation")?;
                    ensure!(
                        fields
                            .keys()
                            .all(|k| FIELDS.contains(&k.as_str()) || k == "retired"),
                        "unknown obligation field"
                    );
                    ensure!(
                        o.get("retired").is_none_or(Value::is_string),
                        "invalid retirement reason"
                    );
                    let prev = cal
                        .items
                        .get(str(&o["id"]))
                        .context("update for unknown obligation")?;
                    ensure!(
                        prev.fields["entity"] == o["entity"],
                        "entity change in calendar entry {seq}"
                    );
                    let mut patch = json!({"id":o["id"],"reason":out["reason"]});
                    if !str(&o["retired"]).is_empty() {
                        ensure!(o["retired"] == out["reason"], "retirement reason mismatch");
                        patch["retire"] = true.into();
                    }
                    // Go records the complete updated obligation, not a patch.
                    for (k, v) in fields {
                        if !matches!(k.as_str(), "id" | "entity" | "retired")
                            && *v != prev.fields[k]
                        {
                            patch[k] = v.clone();
                        }
                    }
                    cal.update_obligation(&patch, at)
                }
                _ => unreachable!(),
            }
            .with_context(|| format!("cannot replay calendar entry {seq}"))?;
        }
        Ok(cal)
    }

    pub fn add_obligation(&mut self, o: &Value, today: NaiveDate) -> Result<()> {
        self.insert(o, Some(today))
    }

    pub fn update_obligation(&mut self, patch: &Value, today: NaiveDate) -> Result<()> {
        let item = self
            .items
            .get_mut(str(&patch["id"]))
            .context("unknown obligation")?;
        ensure!(!item.seeded, "seed changes belong in the source record");
        ensure!(!item.retired, "retired obligation");
        let reason = str(&patch["reason"]).trim();
        ensure!(reason.chars().count() >= 5, "change reason required");
        let mut next = item.fields.clone();
        let mut retire = false;
        for (k, v) in patch.as_object().context("expected update object")? {
            match k.as_str() {
                "id" | "reason" => (),
                "retire" => retire = v.as_bool().context("retire must be boolean")?,
                field if FIELDS[2..].contains(&field) => next[k] = v.clone(),
                _ => bail!("invalid update field {k}"),
            }
        }
        if retire {
            ensure!(next == item.fields, "retire separately from edits");
            item.retired = true;
            item.current_claim_start = item.claims.len();
        } else {
            let next = normalize(&next, Some(today))?;
            ensure!(next != item.fields, "nothing changed");
            if ["due", "repeat", "proof", "source", "title"]
                .iter()
                .any(|k| next[*k] != item.fields[*k])
            {
                ensure!(
                    item.proofs.is_empty(),
                    "cannot change a proven series, retire and add a new obligation"
                );
                item.current_claim_start = item.claims.len();
            }
            item.fields = next;
        }
        item.changes
            .push(json!({"on":today.to_string(),"update":patch}));
        Ok(())
    }

    /// The caller supplies an independently obtained, trusted log prefix.
    /// A successful transaction alone is insufficient. A non-calendar result
    /// must explicitly attest to this company's obligation, occurrence and
    /// proof criterion. No operator or chain verification happens offline.
    pub fn record_proof(&mut self, claim: &Value, entries: &[Value]) -> Result<()> {
        let id = str(&claim["id"]);
        let item = self.items.get_mut(id).context("unknown obligation")?;
        let due = item.next()?.context("no open occurrence")?.to_string();
        ensure!(claim["due"] == due, "open occurrence of {id} due {due}");
        let reference = str(&claim["evidence"]);
        ensure!(
            (5..=500).contains(&str(&claim["summary"]).trim().chars().count()),
            "summary must have 5 to 500 characters"
        );
        ensure!(
            !reference.starts_with("record:") && !reference.starts_with("tx:"),
            "external evidence requires independent verification"
        );
        let seq = reference
            .strip_prefix("seq:")
            .context("invalid evidence reference")?
            .parse::<usize>()?;
        ensure!(reference == format!("seq:{seq}"), "noncanonical seq");
        let e = entries.get(seq).context("missing evidence entry")?;
        let action = str(&e["action"])
            .trim()
            .trim_start_matches(approval::TOOL_PREFIX);
        ensure!(
            entry::int(&e["seq"]) == Some(seq)
                && e["kind"] == "result"
                && e["outcome"] == "success"
                && !action.is_empty()
                && !CALENDAR_ACTIONS.contains(&action),
            "need a successful non-calendar result"
        );
        let binding = &e["output"]["result"]["compliance"];
        ensure!(
            binding["id"] == id
                && binding["entity"] == item.fields["entity"]
                && binding["due"] == due
                && binding["proof"] == item.fields["proof"]
                && !str(&binding["receipt"]).trim().is_empty(),
            "result does not prove this entity, obligation, occurrence and requirement"
        );
        item.current_claim_start = item.claims.len();
        item.proofs
            .push(json!({"id":id,"due":due,"evidence":reference,"summary":claim["summary"]}));
        Ok(())
    }

    pub fn list_obligations(&self, today: NaiveDate) -> Result<Value> {
        self.report(today, View::Offline)
    }

    fn report(&self, today: NaiveDate, view: View) -> Result<Value> {
        let mut rows = self
            .items
            .values()
            .map(|o| o.row(today, view))
            .collect::<Result<Vec<_>>>()?;
        fn sort_key(row: &Value) -> (bool, &str, &str) {
            (
                row["next_due"].is_null(),
                str(&row["next_due"]),
                str(&row["id"]),
            )
        }
        rows.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
        let mode = match view {
            View::Offline => "local_preview",
            View::Manager => "manager_log",
        };
        Ok(json!({"mode":mode,"as_of":today.to_string(),"obligations":rows}))
    }
}

/// Read-only view of an obligation seed. Current proofs, operator records and
/// subsequent amendments require a separate, verified log prefix.
pub fn preview(seed: &Value, today: NaiveDate) -> Result<Value> {
    Calendar::from_seed(seed)?.list_obligations(today)
}
