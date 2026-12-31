//! Fixed L4 questions over admitted evidence. The caller authenticates the
//! evaluator and its output. This library checks the reported executable,
//! program digest, result inventory and line ranges. Operations also pin the local executable.
use crate::jcs;
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use serde_json::Value;

pub mod office;
#[cfg(test)]
mod redline;
#[cfg(test)]
mod supplier;

// Legalese L4 build 126. Pin the extracted CLI, never a user-supplied digest.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const PIN: &str = "e4e2c82bfe3717b01feac26e32e7a9303489c94e6aa63b95141fe66948e28ecb";
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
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

use std::{
    fs,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// The child sees only the fixed program and the projected findings.
pub(crate) fn evaluate(bin: &std::path::Path, program: &str) -> Result<Evaluation> {
    let dir = tempfile::tempdir()?;
    let bin = bin.canonicalize().context("missing L4 executable")?;
    ensure!(
        jcs::sha256(&fs::read(&bin)?) == PIN,
        "unexpected L4 executable"
    );
    fs::write(dir.path().join("trial.l4"), program)?;
    let output = tempfile::tempfile()?;
    let mut child = Command::new(bin)
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .args(["run", "trial.l4", "--json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success());
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("L4 timeout");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    use std::os::unix::fs::FileExt;
    let len = output.metadata()?.len();
    ensure!(len <= 65536);
    let mut bytes = vec![0; len as usize];
    output.read_exact_at(&mut bytes, 0)?;
    Ok(Evaluation {
        executable_sha256: PIN.into(),
        program_sha256: jcs::sha256(program.as_bytes()),
        report: bytes,
    })
}
