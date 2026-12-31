//! The second directory remembers the last durable Office head. This detects
//! restoring the company log alone. A rollback of both volumes needs a separate
//! witness. Advisory locks coordinate the supported local service writers.
use super::*;
use anyhow::ensure;
use std::{fs::File, os::unix::fs::PermissionsExt};

pub(super) struct Checkpoint {
    folder: PathBuf,
    _lock: File,
    activated: std::sync::OnceLock<()>,
}

fn lock(dir: &Path) -> Result<File> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(".office-writer"))?;
    file.try_lock()
        .context("another Office writer is running")?;
    Ok(file)
}

impl Store {
    /// Acquire the writer lease *before* reading or repairing a torn tail.
    pub fn open_writer(dir: &Path, state: Option<&Path>, bootstrap: Option<&str>) -> Result<Self> {
        let writer = lock(dir)?;
        let mut store = Self::open(dir)?;
        store.writer = Some(writer);
        let marker = dir.join(".gateway-checkpoint");
        let Some(state) = state else {
            ensure!(
                !marker.try_exists()?,
                "configured gateway log requires its checkpoint volume"
            );
            return Ok(store);
        };
        let checkpoint = Checkpoint {
            folder: state.to_owned(),
            _lock: lock(state)?,
            activated: Default::default(),
        };
        let here = dir.canonicalize()?;
        let there = state.canonicalize()?;
        ensure!(
            !here.starts_with(&there) && !there.starts_with(&here),
            "use separate checkpoint and log directories"
        );
        ensure!(
            fs::metadata(state)?.permissions().mode() & 0o077 == 0,
            "checkpoint directory must be private"
        );
        let path = state.join("head.json");
        if path.try_exists()? {
            let head = jcs::decode(&fs::read(&path)?)?;
            let count = entry::int(&head["entries"]).context("invalid checkpoint")?;
            let data = store.data.read().unwrap();
            ensure!(
                count == data.entries.len(),
                "divergent Office log and checkpoint"
            );
            ensure!(marker.is_file(), "missing checkpoint marker");
            let _ = checkpoint.activated.set(());
            let prior = count.checked_sub(1).map(|i| &data.entries[i]);
            ensure!(head == checkpoint_value(prior)?, "Office checkpoint fork");
        } else {
            ensure!(!marker.try_exists()?, "missing prior checkpoint");
            if let Some(tip) = store.last() {
                ensure!(
                    bootstrap.is_some() && tip["entry_sha256"].as_str() == bootstrap,
                    "supply a verified existing log head for first activation"
                );
            } else {
                ensure!(bootstrap.is_none(), "missing existing Office log");
            }
        }
        store.checkpoint = Some(checkpoint);
        Ok(store)
    }
}

fn checkpoint_value(entry: Option<&Entry>) -> Result<serde_json::Value> {
    Ok(if let Some(e) = entry {
        let seq = entry::int(&e["seq"]).context("missing sequence")?;
        let hash = e["entry_sha256"].as_str().context("missing entry hash")?;
        ensure!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        serde_json::json!({"entries":seq + 1, "sha256":hash})
    } else {
        serde_json::json!({"entries":0, "sha256":null})
    })
}

impl Checkpoint {
    pub(super) fn check(&self, dir: &Path, last: Option<&Entry>) -> Result<()> {
        if self.activated.get().is_some() {
            let head = self.folder.join("head.json");
            let meta = fs::symlink_metadata(&head)?;
            ensure!(
                dir.join(".gateway-checkpoint").is_file()
                    && meta.is_file()
                    && meta.len() <= 1024
                    && jcs::decode(&fs::read(head)?)? == checkpoint_value(last)?,
                "checkpoint changed"
            );
        }
        Ok(())
    }
    // Do not enable checkpoint mode on an existing log until startup has
    // validated the signer and prior history and the first append is ready.
    // The caller serializes all activations under the Store write lock.
    pub(super) fn activate(&self, dir: &Path, last: Option<&Entry>) -> Result<()> {
        if self.activated.get().is_some() {
            return Ok(());
        }
        let marker = dir.join(".gateway-checkpoint");
        if !marker.try_exists()? {
            self.publish(last)?;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?
                .sync_all()?;
            File::open(dir)?.sync_all()?;
        }
        let _ = self.activated.set(());
        Ok(())
    }

    pub(super) fn publish(&self, entry: Option<&Entry>) -> Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.folder)?;
        temp.write_all(&jcs::encode(&checkpoint_value(entry)?)?)?;
        temp.as_file().sync_all()?;
        temp.persist(self.folder.join("head.json"))?;
        File::open(&self.folder)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_checkpoint_prevents_stale_admission() -> Result<()> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("office");
        let state = root.path().join("witness");
        let start = || Store::open_writer(&data, Some(&state), None);
        drop(start()?);
        assert!(!data.join(".gateway-checkpoint").exists());
        let store = start()?;
        let row = |n| serde_json::json!({"seq":n,"entry_sha256":"a".repeat(64)});
        store.append(row(0))?;
        let path = state.join("head.json");
        fs::rename(&path, state.join("previous"))?;
        fs::create_dir(&path)?;
        assert!(store.append(row(1)).is_err());
        assert!(!store.healthy());
        assert!(store.checked_all().is_err());
        assert!(store.append(row(2)).is_err());
        drop(store);
        fs::remove_dir(&path)?;
        fs::rename(state.join("previous"), path)?;
        // The missing head is detected before appending the second row.
        assert_eq!(start()?.checked_all()?.len(), 1);
        Ok(())
    }

    #[test]
    fn writer_exclusion_checkpoint_and_fork() -> Result<()> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("office");
        let state = root.path().join("witness");
        let start = || Store::open_writer(&data, Some(&state), None);
        let store = start()?;
        assert!(Store::open_writer(&data, None, None).is_err());
        assert!(start().is_err());
        let row = |i, n: &str| serde_json::json!({"seq":i,"entry_sha256":n.repeat(64)});
        store.append(row(0, "a"))?;
        let file = data.join("entries.jsonl");
        let before = fs::read(&file)?;
        let old_head = fs::read(state.join("head.json"))?;
        store.append(row(1, "b"))?;
        let head = fs::read(state.join("head.json"))?;
        fs::write(state.join("head.json"), old_head)?;
        assert!(store.checked_all().is_err());
        drop(store);
        assert!(start().is_err());
        fs::write(state.join("head.json"), head)?;
        drop(start()?);
        assert!(Store::open_writer(&data, None, None).is_err());
        let valid = fs::read(&file)?;
        fs::write(&file, before)?;
        assert!(start().is_err());
        fs::write(
            &file,
            String::from_utf8(valid.clone())?.replace(&"b".repeat(64), &"c".repeat(64)),
        )?;
        assert!(start().is_err());
        fs::write(&file, valid)?;
        fs::remove_file(state.join("head.json"))?;
        assert!(start().is_err());
        Ok(())
    }
}
