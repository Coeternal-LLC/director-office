use anyhow::{Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};

use crate::jcs;

pub const WITHHELD: &str = "private";
pub const REPLACEMENT: &str = "[office secret withheld]";

pub fn commit(value: Value) -> Result<(Value, Value)> {
    let mut salt = [0; 32];
    getrandom::fill(&mut salt)?;
    let salt = hex::encode(salt);
    let commitment = jcs::hash(&json!({"salt":salt,"value":value}))?;
    Ok((
        json!({"withheld":WITHHELD,"commitment":commitment}),
        json!({"commitment":commitment,"salt":salt,"value":value}),
    ))
}

pub fn check_opening(opening: &Value) -> Result<()> {
    let hash = jcs::hash(&json!({"salt":opening["salt"],"value":opening["value"]}))?;
    ensure!(
        opening["commitment"] == hash,
        "opening does not match commitment {}",
        opening["commitment"]
    );
    Ok(())
}

pub struct Recipients {
    pub names: Vec<String>,
    keys: Vec<age::pq::Recipient>,
}

impl Recipients {
    pub fn parse(text: &str) -> Result<Self> {
        let mut result = Self {
            names: Vec::new(),
            keys: Vec::new(),
        };
        for line in text.lines() {
            ensure!(line.len() < 64 * 1024, "recipient line too long");
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key: age::pq::Recipient = line.parse().map_err(|error| {
                let prefix: String = line.chars().take(20).collect();
                anyhow::anyhow!(
                    "recipient {prefix}...: {error} (only age1pq1 post-quantum recipients)"
                )
            })?;
            result.keys.push(key);
            result.names.push(line.into());
        }
        ensure!(!result.keys.is_empty(), "no recipients");
        Ok(result)
    }

    pub fn seal(&self, file: &Value) -> Result<String> {
        let file = jcs::encode(file)?;
        use std::io::Write;
        let armor =
            age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)?;
        let encryptor = age::Encryptor::with_recipients(
            self.keys.iter().map(|key| key as &dyn age::Recipient),
        )?;
        let mut stream = encryptor.wrap_output(armor)?;
        stream.write_all(&file)?;
        Ok(String::from_utf8(stream.finish()?.finish()?)?)
    }
}

pub fn open(ciphertext: &[u8], identities: &[&dyn age::Identity]) -> Result<Value> {
    use std::io::Read;
    let decryptor = age::Decryptor::new_buffered(age::armor::ArmoredReader::new(ciphertext))?;
    let mut reader = decryptor.decrypt(identities.iter().copied())?;
    let mut plain = zeroize::Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plain)?;
    let value = jcs::decode(&plain)?;
    ensure!(value.is_object(), "private file is not an object");
    Ok(value)
}

#[derive(Default)]
pub struct Guard {
    secrets: std::sync::RwLock<Vec<zeroize::Zeroizing<String>>>,
}

impl Guard {
    pub fn add(&self, secret: String) {
        if secret.len() >= 12 {
            let mut secrets = self.secrets.write().unwrap();
            secrets.push(zeroize::Zeroizing::new(secret));
            secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        }
    }

    pub fn add_bytes(&self, bytes: &[u8]) {
        for secret in [
            hex::encode(bytes),
            hex::encode_upper(bytes),
            STANDARD.encode(bytes),
            STANDARD_NO_PAD.encode(bytes),
            URL_SAFE.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
        ] {
            self.add(secret);
        }
    }

    pub fn clean(&self, value: Value) -> (Value, usize) {
        fn walk(value: Value, clean: &mut impl FnMut(String) -> String) -> Value {
            match value {
                Value::String(value) => Value::String(clean(value)),
                Value::Object(value) => Value::Object(
                    value
                        .into_iter()
                        .map(|(key, value)| (clean(key), walk(value, clean)))
                        .collect(),
                ),
                Value::Array(value) => {
                    Value::Array(value.into_iter().map(|value| walk(value, clean)).collect())
                }
                value => value,
            }
        }
        let mut replaced = 0;
        let secrets = self.secrets.read().unwrap();
        let cleaned = walk(value, &mut |mut value| {
            for secret in secrets.iter() {
                let count = value.matches(secret.as_str()).count();
                if count > 0 {
                    replaced += count;
                    value = value.replace(secret.as_str(), REPLACEMENT);
                }
            }
            value
        });
        (cleaned, replaced)
    }
}
