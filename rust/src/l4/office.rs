//! One exact Office intent and one frozen evidence cutoff.
use super::{Evaluator, booleans, truth};
use crate::jcs;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const INVENTORY: &str = include_str!("capabilities.tsv");
pub const PROCEDURES: &str = include_str!("procedures.tsv");

fn route(id: &str) -> Result<(&'static str, &'static str)> {
    let mut row = INVENTORY
        .lines()
        .chain(PROCEDURES.lines())
        .map(|line| line.split('\t'))
        .find(|parts| parts.clone().next() == Some(id))
        .context("unknown capability")?;
    let group = row.nth(1).context("missing group")?;
    Ok((group, row.next_back().context("missing requirements")?))
}

pub fn requirements(id: &str) -> Result<impl Iterator<Item = &'static str>> {
    Ok(route(id)?.1.split_whitespace())
}

const RULE: &str = include_str!("office.l4");

#[derive(Default, Clone, Copy, Serialize, Deserialize)]
#[repr(u8)]
pub enum Status {
    #[default]
    Missing = 0,
    Verified = 1,
    Contradicted = 2,
    Failed = 3,
}

/// Public reasons only. A choice never changes the charter findings.
#[derive(Clone, Serialize, Deserialize)]
pub struct Choice {
    pub actor: Actor,
    pub selected: String,
    pub alternative: String,
    pub reason: String,
    pub proceed: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub enum Actor {
    Director,
    Manager,
}

/// Each field is a stipulated finding about this exact act, not a model answer.
/// Verified includes a verified determination that the condition does not apply.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub applicable_rule: Status,
    pub power: Status,
    pub separate_power: Status,
    pub eligibility: Status,
    pub combined_access: Status,
    pub conditions: Status,
    pub restrictions: Status,
    pub after_handover: Option<bool>,
    pub specific: BTreeMap<String, Status>,
    pub choice: Option<Choice>,
}

#[derive(Serialize, Debug)]
pub struct Review {
    pub charter_bar: bool,
    pub office_bar: bool,
    pub failed_check: bool,
    pub rule_open: bool,
    pub power_missing: bool,
    pub evidence_missing: bool,
    pub may_continue: bool,
    pub interpretation_open: bool,
    pub declined: bool,
}

impl Evidence {
    pub fn review(&self, evaluate: &Evaluator<'_>, capability: &str) -> Result<Review> {
        if let Some(choice) = &self.choice {
            ensure!(
                choice.selected.trim() != choice.alternative.trim()
                    && [&choice.selected, &choice.alternative, &choice.reason]
                        .iter()
                        .all(|s| !s.trim().is_empty()),
                "incomplete discretionary record"
            );
        }
        let (group, keys) = route(capability)?;
        ensure!(matches!(
            group,
            "named" | "commercial" | "separate" | "independent" | "open" | "fixed" | "procedure"
        ));
        ensure!(
            self.specific
                .keys()
                .all(|k| keys.split_whitespace().any(|name| name == k)),
            "unrecognized prerequisite"
        );
        let mut statuses = Vec::new();
        for key in keys.split_whitespace() {
            let status = self.specific.get(key).copied().unwrap_or_default();
            statuses.push((status as u8).to_string());
        }
        ensure!(!statuses.is_empty());
        let mut program = format!("specificChecks MEANS LIST {}\n", statuses.join(", "));
        for (name, value) in [
            ("splitRole", group == "separate"),
            ("independentRole", group == "independent"),
            ("designOpen", group == "open"),
            ("fixedIdentity", group == "fixed"),
            ("knownPhase", self.after_handover.is_some()),
            ("afterHandover", self.after_handover == Some(true)),
        ] {
            program.push_str(&format!("{name} MEANS {}\n", truth(value)));
        }
        for (name, value) in [
            ("applicableRule", self.applicable_rule),
            ("power", self.power),
            ("separatePower", self.separate_power),
            ("eligibility", self.eligibility),
            ("combinedAccess", self.combined_access),
            ("conditions", self.conditions),
            ("restrictions", self.restrictions),
        ] {
            program.push_str(&format!("{name} MEANS {}\n", value as u8));
        }
        program.push_str(RULE);
        let answers = booleans(evaluate, &program)?;
        let [
            charter_bar,
            office_bar,
            failed_check,
            rule_open,
            power_missing,
            evidence_missing,
            may_continue,
        ] = answers[..]
        else {
            anyhow::bail!("wrong Office question inventory")
        };
        ensure!(
            may_continue
                == !(charter_bar
                    || office_bar
                    || failed_check
                    || rule_open
                    || power_missing
                    || evidence_missing),
            "inconsistent L4 answer"
        );
        Ok(Review {
            charter_bar,
            office_bar,
            failed_check,
            rule_open,
            power_missing,
            evidence_missing,
            may_continue,
            interpretation_open: self.choice.is_some(),
            declined: self.choice.as_ref().is_some_and(|choice| !choice.proceed),
        })
    }
}

/// No raw intent contents or credentials are passed to L4.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Challenge {
    pub intent: String,
    pub head: Option<String>,
    pub edition: String,
}

impl Challenge {
    pub fn new(expected: &Value, head: Option<String>, charter: &[u8]) -> Result<Self> {
        ensure!(expected["kind"] == "intent");
        Ok(Self {
            intent: jcs::hash(expected)?,
            head,
            edition: jcs::sha256(charter),
        })
    }
}

/// A trusted evidence source must bind its evidence to the challenge.
/// The request is available only to the local source. L4 receives statuses only.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub binding: Challenge,
    pub capability: String,
    pub evidence: Evidence,
}

/// Record a refusal, missing evidence, verification failure, or a choice
/// separately. The caller supplies the current exact intent, head and edition.
pub fn check(
    evaluate: &Evaluator<'_>,
    fields: &Value,
    head: Option<String>,
    charter: &[u8],
    packet: Option<Packet>,
) -> Result<(bool, Value)> {
    let actual = Challenge::new(fields, head, charter)?;
    let mut record = json!({"actual":actual,"matched":false,"rule_sha256":jcs::sha256(RULE.as_bytes()),
            "procedures_sha256":jcs::sha256(PROCEDURES.as_bytes()),"inventory_sha256":jcs::sha256(INVENTORY.as_bytes()),"expected_l4":super::PIN});
    let Some(packet) = packet else {
        record["stop"] = "missing evidence packet".into();
        return Ok((false, record));
    };
    if packet.binding != actual {
        record["stop"] = "mismatched act, head or edition".into();
        return Ok((false, record));
    }
    record["matched"] = true.into();
    if route(&packet.capability).is_err() {
        record["stop"] = "unmapped capability".into();
        return Ok((false, record));
    }
    record["capability"] = packet.capability.clone().into();
    record["evidence"] = json!(packet.evidence);
    let missing: Vec<_> = requirements(&packet.capability)?
        .filter(|k| {
            matches!(
                packet.evidence.specific.get(*k),
                None | Some(Status::Missing)
            )
        })
        .collect();
    record["missing"] = json!(missing);
    let Ok(review) = packet.evidence.review(evaluate, &packet.capability) else {
        record["stop"] = "L4 verification failed".into();
        return Ok((false, record));
    };
    record["review"] = json!(review);
    let stop = if review.charter_bar || review.office_bar {
        Some("refuse")
    } else if review.failed_check {
        Some("hold for verification")
    } else if !review.may_continue {
        Some("hold for evidence or governing rule")
    } else if review.declined {
        Some("declined under recorded reading")
    } else {
        None
    };
    record["stop"] = json!(stop);
    Ok((stop.is_none(), record))
}

/// Counterfactual regression only. A receipt never settles the authority question.
/// Restrict the event vocabulary to the six synthetic histories.
#[cfg(test)]
pub fn later_effect(evaluate: &Evaluator<'_>, receipt: &Value, forbidden: bool) -> Result<String> {
    ensure!(receipt["issuer"].as_str().is_some_and(|s| !s.is_empty()));
    let event = receipt["event"].as_str().context("missing observation")?;
    ensure!(
        matches!(
            event,
            "signed_amendment_published"
                | "appointment_recorded"
                | "unrestricted_grant_issued"
                | "confidential_information_received"
                | "signed_agreement_received"
                | "funds_debited"
        ),
        "unknown event"
    );
    let rule = include_str!("effects.l4");
    let program = format!("{rule}#EVAL effectOf \"{event}\" {}\n", truth(forbidden));
    let rows = super::run(evaluate, &program)?;
    Ok(serde_json::from_str(&rows[0])?)
}
