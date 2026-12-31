mod checkpoint;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::RwLock,
};

use anyhow::{Context, Result, ensure};

use crate::{
    entry::{self, Entry},
    jcs,
};

/// Check the open file against its path, including when deciding from the
/// in-memory view. A removed log must never silently become an empty new log.
/// The writer lease still assumes an operator-controlled volume.
#[derive(PartialEq, Eq)]
struct Revision {
    device: u64,
    inode: u64,
    length: u64,
    modified: std::time::SystemTime,
}

impl Revision {
    fn new(meta: fs::Metadata) -> Result<Self> {
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o022 == 0,
            "expected a regular journal with a single private writer"
        );
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            length: meta.len(),
            modified: meta.modified()?,
        })
    }

    fn at(path: &Path) -> Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(Self::new(meta)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

struct Journal {
    file: fs::File,
    revision: Revision,
}

impl Journal {
    fn append(&mut self, path: &Path, line: &[u8]) -> Result<()> {
        let start = self.revision.length;
        if let Err(error) = self
            .file
            .write_all(line)
            .and_then(|()| self.file.sync_all())
        {
            self.file
                .set_len(start)
                .and_then(|()| self.file.sync_all())
                .with_context(|| format!("rolling back failed append: {error}"))?;
            return Err(error.into());
        }
        self.revision = Revision::new(self.file.metadata()?)?;
        ensure!(
            Some(self.revision.length) == start.checked_add(line.len() as u64)
                && Revision::at(path)?.as_ref() == Some(&self.revision),
            "journal changed during append"
        );
        Ok(())
    }
}

#[derive(Default)]
struct Data {
    journal: Option<Journal>,
    poisoned: bool,
    entries: Vec<Entry>,
    lines: Vec<Vec<u8>>,
}

pub struct Store {
    writer: Option<fs::File>,
    checkpoint: Option<checkpoint::Checkpoint>,
    path: PathBuf,
    data: RwLock<Data>,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let parent = fs::symlink_metadata(dir)?;
        ensure!(
            parent.is_dir() && parent.mode() & 0o022 == 0,
            "journal directory must have a private writer"
        );
        let path = dir.join("entries.jsonl");
        let mut data = Data::default();
        let mut raw = Vec::new();
        if let Some(revision) = Revision::at(&path)? {
            let mut file = OpenOptions::new().read(true).append(true).open(&path)?;
            ensure!(
                revision == Revision::new(file.metadata()?)?,
                "journal changed while opening"
            );
            file.read_to_end(&mut raw)?;
            ensure!(
                revision == Revision::new(file.metadata()?)? && revision.length == raw.len() as u64,
                "journal changed during read"
            );
            data.journal = Some(Journal { file, revision });
        }
        let mut good = 0;
        for line in raw.split_inclusive(|byte| *byte == b'\n') {
            let Some(line) = line.strip_suffix(b"\n") else {
                break;
            };
            if !line.iter().all(u8::is_ascii_whitespace) {
                let e = entry::parse(line)
                    .with_context(|| format!("{} at byte {good}", path.display()))?;
                data.entries.push(e);
                data.lines.push(line.to_vec());
            }
            good += line.len() + 1;
        }
        if good < raw.len() {
            let journal = data.journal.as_mut().context("missing journal")?;
            journal
                .file
                .set_len(good as u64)
                .context("cutting torn last line")?;
            journal.file.sync_all()?;
            journal.revision = Revision::new(journal.file.metadata()?)?;
        }
        Ok(Self {
            writer: None,
            checkpoint: None,
            path,
            data: RwLock::new(data),
        })
    }

    pub fn last(&self) -> Option<Entry> {
        self.data.read().unwrap().entries.last().cloned()
    }

    pub fn len(&self) -> usize {
        self.data.read().unwrap().entries.len()
    }

    fn check_source(&self, data: &Data) -> Result<()> {
        ensure!(!data.poisoned, "Office writer requires recovery");
        if let Some(cp) = &self.checkpoint {
            cp.check(
                self.path.parent().context("missing journal directory")?,
                data.entries.last(),
            )?;
        }
        ensure!(
            Revision::at(&self.path)?.as_ref() == data.journal.as_ref().map(|j| &j.revision),
            "journal changed outside the Office writer"
        );
        Ok(())
    }

    pub fn healthy(&self) -> bool {
        self.data
            .read()
            .is_ok_and(|data| self.check_source(&data).is_ok())
    }

    fn checked(&self) -> Result<std::sync::RwLockReadGuard<'_, Data>> {
        let data = self
            .data
            .read()
            .map_err(|_| anyhow::anyhow!("Office writer unavailable"))?;
        self.check_source(&data)?;
        Ok(data)
    }

    /// Return the page and prefix length from one checked snapshot. Include
    /// at least one complete row when available, even if it exceeds max_bytes.
    pub(crate) fn read_page(
        &self,
        from: usize,
        limit: usize,
        max_bytes: usize,
    ) -> Result<(Vec<Entry>, usize)> {
        let data = self.checked()?;
        let total = data.entries.len();
        ensure!(from <= total && limit > 0, "invalid journal page");
        let mut end = from;
        let mut bytes = 0usize;
        for line in data.lines[from..].iter().take(limit) {
            bytes = bytes.saturating_add(line.len());
            if end > from && bytes > max_bytes {
                break;
            }
            end += 1;
        }
        Ok((data.entries[from..end].to_vec(), total))
    }

    pub(crate) fn checked_all(&self) -> Result<Vec<Entry>> {
        let data = self.checked()?;
        Ok(data.entries.clone())
    }

    #[cfg(test)]
    pub fn all(&self) -> Vec<Entry> {
        self.data.read().unwrap().entries.clone()
    }

    pub fn lines(&self, from: usize, limit: usize) -> Vec<Vec<u8>> {
        let data = self.data.read().unwrap();
        let end = if limit == 0 {
            data.lines.len()
        } else {
            from.saturating_add(limit).min(data.lines.len())
        };
        data.lines.get(from..end).unwrap_or_default().to_vec()
    }

    pub fn append(&self, entry: Entry) -> Result<()> {
        let mut line = jcs::encode(&entry)?;
        ensure!(line.len() <= 8 << 20, "entry exceeds read page");
        line.push(b'\n');
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Office writer unavailable"))?;
        self.check_source(&data)?;
        entry::verify_anchor(&entry, &data.entries)?;
        let dir = self.path.parent().context("missing journal directory")?;
        if let Some(cp) = &self.checkpoint {
            cp.activate(dir, data.entries.last())?;
        }
        // From the first possible write until both fsyncs and checkpoint
        // publication succeed, an error leaves this writer unusable.
        data.poisoned = true;
        if data.journal.is_none() {
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .append(true)
                .mode(0o600)
                .open(&self.path)?;
            let revision = Revision::new(file.metadata()?)?;
            data.journal = Some(Journal { file, revision });
        }
        data.journal
            .as_mut()
            .context("missing journal")?
            .append(&self.path, &line)?;
        if data.entries.is_empty() {
            fs::File::open(dir)?.sync_all()?;
        }
        if let Some(cp) = &self.checkpoint {
            cp.publish(Some(&entry))?;
        }
        data.poisoned = false;
        line.pop();
        data.entries.push(entry);
        data.lines.push(line);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn append_reopen_and_torn_line() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for seq in 0..3 {
            store.append(json!({"seq":seq,"note":"x"})).unwrap();
        }
        assert_eq!(store.len(), 3);
        assert_eq!(store.last().unwrap()["seq"], 2);
        assert_eq!(store.lines(1, 10).len(), 2);
        assert!(store.lines(5, 10).is_empty());
        let path = dir.path().join("entries.jsonl");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(br#"{"seq":3,"no"#)
            .unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.len(), 3);
        store.append(json!({"seq":3})).unwrap();
        assert_eq!(Store::open(dir.path()).unwrap().len(), 4);
        fs::write(path, b"{\"seq\":0}\nnot json\n{\"seq\":1}\n").unwrap();
        assert!(Store::open(dir.path()).is_err());
    }

    #[test]
    fn removed_replaced_or_modified_log_cannot_be_used_for_authority() -> Result<()> {
        for case in ["removed", "replaced", "truncated", "extended", "symlink"] {
            let dir = tempfile::tempdir()?;
            let store = Store::open(dir.path())?;
            store.append(json!({"seq":0}))?;
            let path = dir.path().join("entries.jsonl");
            let original = dir.path().join("original");
            match case {
                "removed" => fs::remove_file(&path)?,
                "replaced" => {
                    fs::rename(&path, &original)?;
                    fs::copy(&original, &path)?;
                }
                "truncated" => fs::write(&path, b"")?,
                "extended" => OpenOptions::new()
                    .append(true)
                    .open(&path)?
                    .write_all(b"\n")?,
                "symlink" => {
                    fs::rename(&path, &original)?;
                    std::os::unix::fs::symlink(&original, &path)?;
                    assert!(Store::open(dir.path()).is_err());
                }
                _ => unreachable!(),
            }
            assert!(!store.healthy(), "{case}");
            assert!(store.checked_all().is_err(), "{case}");
            assert!(store.read_page(0, 1, 1000).is_err(), "{case}");
            assert!(store.append(json!({"seq":1})).is_err(), "{case}");
        }
        Ok(())
    }

    #[test]
    fn read_page_returns_matching_prefix_length_and_respects_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        assert!(store.read_page(1, 1, 100).is_err());
        for seq in 0..3 {
            store.append(json!({"seq":seq}))?;
        }
        let (page, count) = store.read_page(0, 2, 1000)?;
        assert_eq!(count, 3);
        assert_eq!(page.len(), 2);
        assert_eq!(store.read_page(1, 3, 1)?.0, [json!({"seq":1})]);
        assert!(store.read_page(3, 2, 100)?.0.is_empty());
        Ok(())
    }
}
