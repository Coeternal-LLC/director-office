//! Cross-process Word rehearsal. Each operation runs in a new copy of this
//! unit test. The parent independently retains the current head and
//! ephemeral synthetic keys. Only an anonymous pipe carries secrets.
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

use super::replay::{WordReplay, WordRevision};
use crate::jcs;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use zeroize::Zeroizing;

type Keys = [[u8; 32]; 3];
const CHILD: &str = "COETERNAL_SYNTHETIC_WORD_CHILD";

fn keys() -> Result<Zeroizing<Keys>> {
    let mut result = Zeroizing::new([[0u8; 32]; 3]);
    for key in result.iter_mut() {
        getrandom::fill(key)?;
    }
    Ok(result)
}

fn private_dir() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn apply(dir: &Path, keys: &Keys, request: &Value) -> Result<WordRevision> {
    let value = |key: &str| request[key].as_str().context("invalid fixture command");
    let store = WordReplay::new(dir, value("principal")?, keys)?;
    match value("action")? {
        "create" => store.create(),
        "read" => store.read(value("head")?),
        action => store.deliver(value("head")?, value("delivery")?, action),
    }
}

fn worker(dir: &Path) -> Result<()> {
    let mut input = io::stdin().lock();
    let mut secrets = Zeroizing::new([[0u8; 32]; 3]);
    for key in secrets.iter_mut() {
        input.read_exact(key)?;
    }
    let request: Value = serde_json::from_reader(input)?;
    let summary = match apply(dir, &secrets, &request) {
        Ok(rev) => {
            json!({"ok":true,"head":rev.head,"sequence":rev.sequence,"duplicate":rev.duplicate,
            "state":rev.view["state"],"ended":rev.view["access_removed"],
            "has_receipt":rev.view["receipt"].is_string(),"principal":rev.view["principal"]})
        }
        Err(_) => json!({"ok":false}),
    };
    println!("WORD_RESULT {summary}");
    Ok(())
}

fn child(
    dir: &Path,
    keys: &Keys,
    principal: &str,
    head: &str,
    delivery: &str,
    action: &str,
) -> Result<Value> {
    let mut process = Command::new(env::current_exe()?)
        .args([
            "--exact",
            "services::fixtures::restart::restart_keeps_withdrawal",
            "--nocapture",
        ])
        .env(CHILD, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = process.stdin.take().context("child stdin")?;
    for key in keys {
        pipe.write_all(key)?;
    }
    serde_json::to_writer(
        &mut pipe,
        &json!({"principal":principal,"head":head,"delivery":delivery,"action":action}),
    )?;
    drop(pipe);
    let output = process.wait_with_output()?;
    ensure!(
        output.status.success(),
        "fixture child failed: {}",
        output.status
    );
    let stdout = String::from_utf8(output.stdout)?;
    ensure!(
        !stdout.contains("Avery") && !stdout.contains("vendor.test"),
        "private details leaked"
    );
    let line = stdout
        .lines()
        .find_map(|l| l.split_once("WORD_RESULT "))
        .context("no child summary")?
        .1;
    Ok(serde_json::from_str(line)?)
}

fn head(result: &Value) -> Result<&str> {
    result["head"]
        .as_str()
        .context("command returned no fixture head")
}

#[test]
fn restart_keeps_withdrawal() -> Result<()> {
    if let Some(dir) = env::var_os(CHILD) {
        return worker(Path::new(&dir));
    }
    let d = private_dir()?;
    let k = keys()?;
    let op = |h: &str, id: &str, action: &str| child(d.path(), &k, "Spirit", h, id, action);
    let initial = op("", "", "create")?;
    assert_eq!(initial["state"], "offered");
    let accepted = op(head(&initial)?, "accept-1", "accept")?;
    assert_eq!(accepted["state"], "accepted");
    let path = d.path().join("Spirit.word");
    let stale = fs::read(&path)?;
    let revoked = op(head(&accepted)?, "withdraw-1", "revoke")?;
    let latest = head(&revoked)?;
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["ended"], true);
    assert_eq!(op(head(&accepted)?, "stale", "complete")?["ok"], false);
    assert_eq!(op(latest, "new", "complete")?["ok"], false);
    assert_eq!(op(latest, "new", "reset")?["ok"], false);
    assert_eq!(op("", "", "create")?["ok"], false);
    // An old delivery acknowledgement must never resurrect acceptance.
    let retry = op(latest, "accept-1", "accept")?;
    assert_eq!(retry["duplicate"], true);
    assert_eq!(retry["state"], "revoked");
    assert_eq!(head(&retry)?, latest);
    assert_eq!(retry["has_receipt"], false);
    assert_eq!(op(latest, "accept-1", "revoke")?["ok"], false);
    assert_eq!(op(latest, "", "read")?, revoked);
    // A valid old ciphertext cannot satisfy the independent current head.
    fs::write(path, stale)?;
    assert_eq!(op(latest, "", "read")?["ok"], false);
    Ok(())
}

#[test]
fn matching_duplicate_and_late_receipt_are_recorded_once() -> Result<()> {
    let d = private_dir()?;
    let k = keys()?;
    let op = |h: &str, id: &str, action: &str| child(d.path(), &k, "Spirit", h, id, action);
    let initial = op("", "", "create")?;
    let accepted = op(head(&initial)?, "a", "accept")?;
    let unknown = op(head(&accepted)?, "b", "uncertain")?;
    assert_eq!(unknown["state"], "uncertain");
    assert_eq!(op(head(&unknown)?, "retry", "complete")?["ok"], false);
    let delivered = op(head(&unknown)?, "return", "reconcile")?;
    assert_eq!(delivered["state"], "completed");
    assert_eq!(delivered["has_receipt"], true);
    let again = op(head(&delivered)?, "return", "reconcile")?;
    assert_eq!(again["duplicate"], true);
    assert_eq!(again["sequence"], 3);
    assert_eq!(head(&again)?, head(&delivered)?);
    assert_eq!(op(head(&again)?, "another", "reconcile")?["ok"], false);
    Ok(())
}

#[test]
fn private_appointments_reject_swaps_corruption_and_lost_keys() -> Result<()> {
    let d = private_dir()?;
    let k = keys()?;
    let other = keys()?;
    let creator = WordReplay::new(d.path(), "Creator", &other)?;
    let spirit = WordReplay::new(d.path(), "Spirit", &k)?;
    let s = spirit.create()?;
    let c = creator.create()?;
    let file = d.path().join("Spirit.word");
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o077, 0);
    let mut saved = fs::read(&file)?;
    assert!(!String::from_utf8_lossy(&saved).contains("Avery"));
    assert!(
        WordReplay::new(d.path(), "Spirit", &other)?
            .read(&s.head)
            .is_err()
    );
    for role in [1, 2] {
        let mut altered = Zeroizing::new(*k);
        altered[role] = other[role];
        assert!(
            WordReplay::new(d.path(), "Spirit", &altered)?
                .read(&s.head)
                .is_err()
        );
    }
    // Even with the matching key and head the wrong appointment must fail.
    fs::write(d.path().join("Creator.word"), &saved)?;
    assert!(
        WordReplay::new(d.path(), "Creator", &k)?
            .read(&s.head)
            .is_err()
    );
    assert!(creator.read(&c.head).is_err());
    assert!(spirit.read(&s.head).is_ok());
    saved[14] ^= 1;
    fs::write(&file, &saved)?;
    assert!(spirit.read(&jcs::sha256(&saved)).is_err());
    fs::write(&file, &saved[..10])?;
    assert!(spirit.read(&jcs::sha256(&saved[..10])).is_err());
    assert!(spirit.create().is_err());
    Ok(())
}

#[test]
fn competing_processes_cannot_both_finish_the_same_order() -> Result<()> {
    let d = private_dir()?;
    let k = keys()?;
    let store = WordReplay::new(d.path(), "Spirit", &k)?;
    let first = store.create()?;
    let accepted = store.deliver(&first.head, "a", "accept")?;
    let finish = |id: &str| child(d.path(), &k, "Spirit", &accepted.head, id, "complete");
    let (left, right) = std::thread::scope(|scope| {
        let a = scope.spawn(|| finish("first"));
        let b = scope.spawn(|| finish("second"));
        (a.join().unwrap(), b.join().unwrap())
    });
    let winners: Vec<_> = [left?, right?]
        .into_iter()
        .filter(|result| result["ok"] == true)
        .collect();
    assert_eq!(winners.len(), 1);
    let reopened = store.read(head(&winners[0])?)?;
    assert_eq!(reopened.sequence, 2);
    assert_eq!(reopened.view["state"], "completed");
    Ok(())
}
