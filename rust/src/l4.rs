//! Fixed L4 questions over admitted evidence. The caller authenticates the
//! evaluator and its output. This library checks the reported executable,
//! program digest, result inventory and line ranges, without spawning processes.
use crate::jcs;
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use serde_json::Value;

pub mod office;
pub mod redline;
pub mod supplier;

pub const PIN: &str = "b7bf92117080eab0fb1a17b88711c6451ba8765cdc624ca16c2452ebfac2ae5e";

/// Responses must come from an independently trusted evaluator. The reported
/// hashes bind a result to its inputs, but do not authenticate its source.
pub struct Evaluation {
    pub executable_sha256: String,
    pub program_sha256: String,
    pub report: Vec<u8>,
}

pub type Evaluator<'a> = dyn Fn(&str) -> Result<Evaluation> + 'a;

fn run(evaluate: &Evaluator<'_>, program: &str) -> Result<Vec<String>> {
    let output = evaluate(program)?;
    ensure!(output.executable_sha256 == PIN, "unexpected L4 executable");
    ensure!(
        output.program_sha256 == jcs::sha256(program.as_bytes()),
        "different L4 program"
    );
    ensure!(output.report.len() <= 65536, "oversize L4 report");
    decode(&output.report, program)
}

fn decode(bytes: &[u8], program: &str) -> Result<Vec<String>> {
    std::str::from_utf8(bytes)?;
    let report = jcs::decode(bytes)?;
    ensure!(
        report["ok"] == true && report["file"] == "trial.l4",
        "L4 evaluation failed"
    );
    let rows = report["results"].as_array().context("no L4 results")?;
    let lines: Vec<_> = program
        .lines()
        .enumerate()
        .filter(|(_, s)| s.starts_with("#EVAL "))
        .collect();
    ensure!(
        !lines.is_empty() && rows.len() == lines.len(),
        "incomplete results"
    );
    rows.iter()
        .zip(lines)
        .map(|(row, (i, line))| {
            ensure!(
                row["kind"] == "value"
                    && row["range"] == format!("trial.l4:{}:1-{}", i + 1, line.len() + 1),
                "wrong result location"
            );
            Ok(row["value"].as_str().context("invalid result")?.to_owned())
        })
        .collect()
}

fn truth(v: bool) -> &'static str {
    if v { "TRUE" } else { "FALSE" }
}
fn booleans(evaluate: &Evaluator<'_>, program: &str) -> Result<Vec<bool>> {
    run(evaluate, program)?
        .iter()
        .map(|s| match s.as_str() {
            "TRUE" => Ok(true),
            "FALSE" => Ok(false),
            _ => anyhow::bail!("unexpected L4 value"),
        })
        .collect()
}

#[test]
fn reject_incomplete_or_misbound_output() {
    use serde_json::json;
    let row = |n| json!({"kind":"value","range":format!("trial.l4:{n}:1-11"),"value":"TRUE"});
    let report = |ok: bool, rows: Value| {
        decode(
            json!({"file":"trial.l4","ok":ok,"results":rows})
                .to_string()
                .as_bytes(),
            "#EVAL TRUE\n#EVAL TRUE\n",
        )
    };
    assert!(report(false, json!([row(1), row(2)])).is_err());
    assert!(report(true, json!([row(1)])).is_err());
    assert!(report(true, json!([row(2), row(1)])).is_err());
    assert!(report(true, json!([row(1), row(2)])).is_ok());
}

#[cfg(test)]
mod tests;
