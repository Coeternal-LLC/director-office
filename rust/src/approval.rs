use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};

use crate::{
    entry::{self, Entry},
    jcs, str,
};

pub const PARAMETERS: &str = "operating_parameters";
pub const SEQ_ARG: &str = "authorization_seq";
pub const TOOL_PREFIX: &str = "manager tool: ";
pub const SHOP_LIMIT: &str = "set_shop_limit";
pub const CARD_MAX_PRICE: &str = "card_max_price_cents";
pub const CERTIFICATE_MAX_PRICE: &str = "certificate_max_price_cents";

pub struct Grant<'a> {
    pub seq: usize,
    pub request_seq: usize,
    pub proposal: &'a Value,
}

pub fn decision(result: &Entry) -> String {
    for line in str(&result["output"]["content"]).lines() {
        let line = line.trim().trim_matches(['*', '`']).trim();
        if let Some(rest) = line.strip_prefix("DECISION:") {
            return rest
                .trim_matches(['*', '`', ' ', '.'])
                .trim()
                .to_lowercase();
        }
    }
    String::new()
}

pub fn find<'a>(entries: &'a [Entry], seq: usize, kind: &str) -> Result<Grant<'a>> {
    let result = entries
        .get(seq)
        .ok_or_else(|| anyhow!("{SEQ_ARG} {seq} is not in the log"))?;
    ensure!(
        result["kind"] == "result"
            && result["role"] == "director"
            && result["operation"] == "decide",
        "seq {seq} is not a Director decision"
    );
    ensure!(
        result["outcome"] == "success",
        "the Director call at seq {seq} did not succeed"
    );
    let verdict = decision(result);
    ensure!(
        verdict == "authorize",
        "the Director's decision at seq {seq} is {verdict:?}; only \"authorize\" approves"
    );
    let request_seq = entry::int(&result["refers_to"]["seq"])
        .filter(|index| {
            *index < seq
                && entries[*index]["kind"] == "intent"
                && entries[*index]["role"] == "director"
        })
        .ok_or_else(|| anyhow!("seq {seq} does not answer a Director request"))?;
    let proposal = &entries[request_seq]["input"]["request"]["context"]["proposal"];
    ensure!(
        proposal.is_object() && proposal["kind"] == kind,
        "the request at seq {request_seq} holds no {kind:?} proposal (context.proposal.kind)"
    );
    Ok(Grant {
        seq,
        request_seq,
        proposal,
    })
}

pub fn used(entries: &[Entry], seq: usize, tool: &str, own_hash: &str) -> Result<()> {
    let action = format!("{TOOL_PREFIX}{tool}");
    let results: BTreeMap<_, _> = entries
        .iter()
        .filter(|e| e["kind"] == "result" && e["action"] == action)
        .filter_map(|e| Some((entry::int(&e["refers_to"]["seq"])?, &e["outcome"])))
        .collect();
    for e in entries.iter().filter(|e| {
        e["kind"] == "intent"
            && e["action"] == action
            && (own_hash.is_empty() || e["entry_sha256"] != own_hash)
    }) {
        let args =
            serde_json::from_str::<Value>(str(&e["input"]["arguments_text"])).unwrap_or_default();
        if entry::int(&args[SEQ_ARG]) != Some(seq) {
            continue;
        }
        let intent_seq = entry::int(&e["seq"]).unwrap_or_default();
        match results.get(&intent_seq).map(|value| str(value)) {
            Some("failure") => continue,
            None | Some("") => anyhow::bail!(
                "the approval at seq {seq} was already cited by {tool} at seq {intent_seq}, which has no result"
            ),
            _ => anyhow::bail!(
                "the approval at seq {seq} was already used by {tool} at seq {intent_seq}"
            ),
        }
    }
    Ok(())
}

pub fn differences(proposal: &Value, args: &Value, keys: &[&str], sets: &[&str]) -> Vec<String> {
    fn normalize(value: &Value, set: bool) -> Value {
        match value {
            Value::String(text) => text.trim().into(),
            Value::Array(values) => {
                let mut values: Vec<_> = values.iter().map(|item| normalize(item, false)).collect();
                if set {
                    values.sort_by_key(Value::to_string);
                }
                values.into()
            }
            value => value.clone(),
        }
    }
    fn display(value: &Value) -> String {
        if value.is_null() {
            "nothing".into()
        } else {
            value.to_string()
        }
    }
    let mut out = Vec::new();
    for &key in keys {
        let a = normalize(&proposal[key], sets.contains(&key));
        let b = normalize(&args[key], sets.contains(&key));
        if jcs::encode(&a).ok() != jcs::encode(&b).ok() {
            out.push(format!(
                "{key}: approved {}, called with {}",
                display(&a),
                display(&b)
            ));
        }
    }
    out
}

pub struct Parameters {
    pub seq: usize,
    pub tools: crate::Object,
    pub audit: Value,
    pub manager: Value,
}

pub const AUDIT_KEYS: &[&str] = &[
    "model",
    "max_requested_per_day",
    "max_requested_cost_usd_per_day",
    "max_focus_chars",
    "open_intent_minutes",
];
pub const MANAGER_KEYS: &[&str] = &["model", "max_steps"];

fn settings(prop: &Value, name: &str, keys: &[&str], seq: usize) -> Result<Value> {
    let raw = &prop[name];
    if raw.is_null() {
        return Ok(json!({}));
    }
    let map = raw.as_object().ok_or_else(|| anyhow!("the operating parameters set at seq {seq} have a {name} entry that is not an object, so they permit nothing"))?;
    for (key, value) in map {
        ensure!(
            keys.contains(&key.as_str()),
            "the operating parameters set at seq {seq} have an unknown {name} key {key:?}, so they permit nothing"
        );
        if key == "model" {
            ensure!(
                value.is_string(),
                "the operating parameters set at seq {seq} give a {name} model that is not a string, so they permit nothing"
            );
        } else {
            ensure!(
                value.as_f64().is_some_and(|value| value >= 0.0),
                "the operating parameters set at seq {seq} give {name} {key} that is not a non-negative number, so they permit nothing"
            );
        }
    }
    Ok(raw.clone())
}

pub fn in_force(entries: &[Entry]) -> Result<Option<Parameters>> {
    for seq in (0..entries.len()).rev() {
        let Ok(grant) = find(entries, seq, PARAMETERS) else {
            continue;
        };
        let prop = grant.proposal;
        let mut tools = prop["tools"].as_object().cloned().ok_or_else(|| anyhow!("the operating parameters set at seq {seq} have no tools object, so they permit nothing"))?;
        let audit = settings(prop, "audit", AUDIT_KEYS, seq)?;
        let manager = settings(prop, "manager", MANAGER_KEYS, seq)?;
        for (name, limits) in &mut tools {
            if limits.is_null() {
                *limits = json!({});
            } else {
                ensure!(
                    limits.is_object(),
                    "the operating parameters set at seq {seq} give {name} limits that are not an object, so they permit nothing"
                );
            }
        }
        return Ok(Some(Parameters {
            seq,
            tools,
            audit,
            manager,
        }));
    }
    Ok(None)
}

pub fn whole(value: &Value) -> Option<i64> {
    let value = value.as_f64()?;
    (value.fract() == 0.0
        && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&value))
    .then_some(value as i64)
}

pub fn cents(limits: &Value, key: &str) -> Result<i64> {
    whole(&limits[key]).filter(|&n| n >= 0).ok_or_else(|| {
        anyhow!("the operating parameters set no {key} for this tool, so it cannot be used")
    })
}

pub fn shop_limit(entries: &[Entry], name: &str) -> Option<(i64, usize)> {
    entries.iter().enumerate().rev().find_map(|(seq, e)| {
        let result = &e["output"]["result"];
        if e["kind"] == "result"
            && e["action"] == "manager tool: set_shop_limit"
            && e["outcome"] == "success"
            && result["name"] == name
        {
            return whole(&result["cents"])
                .filter(|&n| n >= 0)
                .map(|n| (n, seq));
        }
        None
    })
}

pub fn shop_limits(entries: &[Entry], unset: &str) -> Value {
    [CARD_MAX_PRICE, CERTIFICATE_MAX_PRICE]
        .into_iter()
        .map(|name| {
            let value = shop_limit(entries, name)
                .map(|(cents, seq)| json!({"cents":cents,"set_at_seq":seq}))
                .unwrap_or_else(|| unset.into());
            (name.into(), value)
        })
        .collect::<crate::Object>()
        .into()
}

pub fn proposal_of(request: &Value) -> &Value {
    let context = &request["context"];
    if context["proposal"].is_object() {
        &context["proposal"]
    } else if context["product_proposal"].is_object() {
        &context["product_proposal"]
    } else {
        &Value::Null
    }
}
