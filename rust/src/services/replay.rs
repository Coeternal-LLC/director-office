//! A single synthetic identity order per company in a trusted local test directory.
//! The caller retains the current ciphertext hash independently. A previous,
//! correctly encrypted prefix alone cannot establish that an order is still live.
//! This process test replays deterministic local transitions only. Never add a
//! vendor call to the replay path or use these test signers for live authority.

use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const SCHEMA: &str = "coeternal-simulated-word/identity-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    delivery: String,
    action: String,
    // Bind each observed result, including receipt, to the original fixture
    // writings. A changed template or differing signer fails closed on reload.
    appointment: String,
    view: Value,
    signatures: Vec<String>,
}

impl Event {
    fn capture(queue: &DemoQueue, delivery: &str, action: &str) -> Result<Self> {
        let mut signatures = Vec::new();
        for proof in &queue.queue.orders[ID].writings {
            signatures.push(proof.signature.to_pem(ssh_key::LineEnding::LF)?);
        }
        Ok(Self {
            delivery: delivery.into(),
            action: action.into(),
            appointment: jcs::hash(&json!(&queue.queue.agreement))?,
            view: private_view(queue),
            signatures,
        })
    }
}

// Journal history is never reset. A lost receipt can be reconciled without
// reattempting the external step.
fn private_view(queue: &DemoQueue) -> Value {
    let mut view = queue.view();
    if let Some(actions) = view["actions"].as_array_mut() {
        actions.retain(|a| a != "reset");
        if queue.queue.orders[ID].state == State::Uncertain {
            actions.push("reconcile".into());
        }
    }
    view
}

/// A read-only result. Every mutation must reacquire the file lock and replay
/// against the current head, even if a caller retains a stale revision.
pub struct WordRevision {
    pub head: String,
    pub sequence: usize,
    pub duplicate: bool,
    /// Synthetic private order details. Keep this out of public logs.
    pub view: Value,
}

/// Rehearsal harness only. Use a separate directory and three fresh random
/// fixture seeds (storage, principal, Word) per appointment. Custody and the
/// independent head are supplied by the test caller, never loaded from disk.
pub struct WordReplay<'a> {
    dir: &'a Path,
    principal: Principal,
    seeds: &'a [[u8; 32]; 3],
}

impl<'a> WordReplay<'a> {
    pub fn new(dir: &'a Path, principal: &str, seeds: &'a [[u8; 32]; 3]) -> Result<Self> {
        let principal = match principal {
            "Spirit" => Principal::Spirit,
            "Creator" => Principal::Creator,
            _ => bail!("unknown fixture principal"),
        };
        let meta = fs::symlink_metadata(dir)?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "use a private directory"
        );
        ensure!(
            seeds[0] != seeds[1] && seeds[0] != seeds[2] && seeds[1] != seeds[2],
            "separate fixture keys required"
        );
        Ok(Self {
            dir,
            principal,
            seeds,
        })
    }

    fn path(&self) -> PathBuf {
        self.dir.join(format!("{:?}.word", self.principal))
    }

    fn lock(&self) -> Result<File> {
        // Stable lock file survives atomic replacement of the encrypted data.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.path().with_extension("lock"))?;
        file.lock()?;
        Ok(file)
    }

    fn initial(&self) -> Result<DemoQueue> {
        let (queue, _) = DemoQueue::with_signers(
            self.principal,
            Assignment::Identity,
            key_from_seed(&self.seeds[1])?,
            key_from_seed(&self.seeds[2])?,
        )?;
        Ok(queue)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new((&self.seeds[0]).into())
    }

    fn context(&self) -> String {
        format!("{SCHEMA}/{:?}/{ID}", self.principal)
    }

    fn write(&self, events: &[Event], first: bool) -> Result<String> {
        let plaintext = Zeroizing::new(serde_json::to_vec(events)?);
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce)?;
        let encrypted = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: self.context().as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("word fixture encryption failed"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend(encrypted);
        let mut file = tempfile::NamedTempFile::new_in(self.dir)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        if first {
            file.persist_noclobber(self.path())?;
        } else {
            file.persist(self.path())?;
        }
        File::open(self.dir)?.sync_all()?;
        Ok(jcs::sha256(&bytes))
    }

    fn load(&self, head: &str) -> Result<(Vec<Event>, DemoQueue)> {
        let bytes = fs::read(self.path())?;
        ensure!(
            bytes.len() >= 12 + 16 && jcs::sha256(&bytes) == head,
            "stale or damaged word fixture"
        );
        let (nonce, data) = bytes.split_at(12);
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: data,
                        aad: self.context().as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("word fixture failed authentication"))?,
        );
        let events: Vec<Event> = serde_json::from_slice(&plain)?;
        ensure!(!events.is_empty(), "missing signed offer");
        let mut queue = self.initial()?;
        let mut seen = std::collections::BTreeSet::new();
        for (i, event) in events.iter().enumerate() {
            ensure!(
                seen.insert(&event.delivery),
                "duplicate delivery in saved history"
            );
            if i == 0 {
                ensure!(
                    event.delivery == "initial" && event.action == "offer",
                    "invalid first event"
                );
            } else {
                Self::apply(&mut queue, &event.action)?;
            }
            let actual = Event::capture(&queue, &event.delivery, &event.action)?;
            ensure!(
                actual.appointment == event.appointment
                    && actual.view == event.view
                    && actual.signatures == event.signatures,
                "order replay diverged"
            );
        }
        Ok((events, queue))
    }

    fn apply(queue: &mut DemoQueue, action: &str) -> Result<()> {
        // UI reset deliberately unavailable. Reconciliation records a receipt
        // for an uncertain attempt, never retries the identity check.
        match action {
            "accept" | "decline" | "complete" | "guarantee" | "uncertain" | "revoke" => {
                queue.action(action)
            }
            "reconcile" => {
                let digest = queue.queue.orders[ID].occurrence_digest()?;
                queue.queue.record_receipt(ID, &digest, RECEIPT.into())
            }
            _ => bail!("unsupported word fixture event"),
        }
    }

    /// Never replaces an existing journal, even if the old file is unreadable.
    pub fn create(&self) -> Result<WordRevision> {
        let _guard = self.lock()?;
        let q = self.initial()?;
        let head = self.write(&[Event::capture(&q, "initial", "offer")?], true)?;
        Ok(WordRevision {
            head,
            sequence: 0,
            duplicate: false,
            view: private_view(&q),
        })
    }

    pub fn read(&self, expected_head: &str) -> Result<WordRevision> {
        let _guard = self.lock()?;
        let (events, q) = self.load(expected_head)?;
        Ok(WordRevision {
            head: expected_head.into(),
            sequence: events.len() - 1,
            duplicate: false,
            view: private_view(&q),
        })
    }

    pub fn deliver(
        &self,
        expected_head: &str,
        delivery: &str,
        action: &str,
    ) -> Result<WordRevision> {
        ensure!(
            !delivery.trim().is_empty() && delivery.len() <= 128 && delivery != "initial",
            "invalid delivery id"
        );
        let _guard = self.lock()?;
        let (mut events, mut q) = self.load(expected_head)?;
        let previous = events.iter().find(|e| e.delivery == delivery);
        let duplicate = previous.is_some();
        let head = if let Some(event) = previous {
            ensure!(
                event.action == action,
                "delivery id already bound to another action"
            );
            expected_head.to_owned()
        } else {
            Self::apply(&mut q, action)?;
            events.push(Event::capture(&q, delivery, action)?);
            self.write(&events, false)?
        };
        Ok(WordRevision {
            head,
            sequence: events.len() - 1,
            duplicate,
            view: private_view(&q),
        })
    }
}
