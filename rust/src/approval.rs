use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};

use crate::{
    entry::{self, Entry},
    str,
};

pub const PARAMETERS: &str = "operating_parameters";
pub const SEQ_ARG: &str = "authorization_seq";
pub const TOOL_PREFIX: &str = "manager tool: ";
pub struct Grant<'a> {
    pub seq: usize,
    pub request_seq: usize,
    pub proposal: &'a Value,
}

pub fn decision(result: &Entry) -> String {
    let mut answers = str(&result["output"]["content"])
        .lines()
        .filter_map(|line| {
            let line = line.trim().trim_matches(['*', '`']).trim();
            line.strip_prefix("DECISION:")
                .map(|r| r.trim_matches(['*', '`', ' ', '.']).trim().to_lowercase())
        });
    let decision = answers.next().unwrap_or_default();
    if answers.next().is_some() {
        String::new()
    } else {
        decision
    }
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

#[test]
fn conflicting_decisions_have_no_effect() {
    assert_eq!(
        decision(
            &serde_json::json!({"output":{"content":"DECISION: authorize\nDECISION: refuse"}})
        ),
        ""
    );
}
