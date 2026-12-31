use std::{collections::BTreeSet, fs, path::Path};

use anyhow::{Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};

use crate::{entry::Entry, jcs, list, str};

pub const SCHEMA: &str = "coeternal.private/v1";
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

#[derive(Default)]
pub struct Part {
    pub openings: Vec<Value>,
    pub request_body: Value,
    pub responses: Vec<Value>,
}

impl Part {
    pub fn is_empty(&self) -> bool {
        self.openings.is_empty() && self.request_body.is_null() && self.responses.is_empty()
    }

    pub fn file(&self, writer: &str, entry: &Entry) -> Value {
        json!({"schema":SCHEMA,"writer":writer,"seq":entry["seq"],
            "entry_sha256":entry["entry_sha256"],"openings":self.openings,
            "request_body":self.request_body,"responses":self.responses})
    }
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

    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&fs::read_to_string(path)?)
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

pub fn markers(value: &Value) -> Vec<&str> {
    fn walk<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::Object(object) => {
                if v["withheld"] == WITHHELD {
                    let commitment = str(&v["commitment"]);
                    if !commitment.is_empty() {
                        out.push(commitment);
                    }
                } else {
                    for value in object.values() {
                        walk(value, out);
                    }
                }
            }
            Value::Array(values) => {
                for value in values {
                    walk(value, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, &mut out);
    out.sort_unstable();
    out
}

pub fn check(file: &Value, entry: &Entry) -> Vec<String> {
    let seq = &entry["seq"];
    if file["schema"] != SCHEMA
        || file["entry_sha256"] != entry["entry_sha256"]
        || crate::entry::int(&file["seq"]) != crate::entry::int(seq)
    {
        return vec![format!(
            "private file for seq {} does not belong to this entry",
            file["seq"]
        )];
    }
    let mut problems = Vec::new();
    let mut opened = BTreeSet::new();
    for opening in list(&file["openings"]) {
        match check_opening(opening) {
            Ok(()) => {
                opened.insert(str(&opening["commitment"]));
            }
            Err(error) => problems.push(format!("seq {seq}: {error}")),
        }
    }
    for commitment in markers(&entry["output"]) {
        if !opened.contains(commitment) {
            problems.push(format!(
                "seq {seq}: withheld value {} has no opening",
                commitment.chars().take(12).collect::<String>()
            ));
        }
    }
    let mut expected: BTreeSet<_> = list(&entry["evidence"]["fetches"])
        .iter()
        .map(|fetch| str(&fetch["response_sha256"]))
        .filter(|hash| !hash.is_empty())
        .collect();
    for response in list(&file["responses"]) {
        let hash = str(&response["response_sha256"]);
        let wanted = expected.remove(hash);
        if !wanted || !response_bytes(response).is_ok_and(|body| jcs::sha256(&body) == hash) {
            problems.push(format!(
                "seq {seq}: a response body does not match a fetch the entry records"
            ));
        }
    }
    for hash in expected {
        problems.push(format!(
            "seq {seq}: no body for fetched response {}",
            hash.chars().take(12).collect::<String>()
        ));
    }
    if !file["request_body"].is_null()
        && !jcs::hash(&file["request_body"])
            .is_ok_and(|hash| entry["model_call"]["request_sha256"] == hash)
    {
        problems.push(format!(
            "seq {seq}: request body does not hash to request_sha256"
        ));
    }
    problems
}

pub fn response_body(bytes: &[u8]) -> Value {
    let sha = jcs::sha256(bytes);
    match std::str::from_utf8(bytes) {
        Ok(body) => json!({"response_sha256":sha,"body":body}),
        Err(_) => json!({"response_sha256":sha,"body_base64":STANDARD.encode(bytes)}),
    }
}

pub fn response_bytes(body: &Value) -> Result<Vec<u8>> {
    if let Some(text) = body["body"].as_str() {
        Ok(text.as_bytes().to_vec())
    } else {
        Ok(STANDARD.decode(str(&body["body_base64"]))?)
    }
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

    pub fn add_env(&self, values: impl IntoIterator<Item = (String, String)>) {
        for (key, value) in values {
            let key = key.to_ascii_uppercase();
            if !key.ends_with("_SHA256")
                && [
                    "KEY",
                    "TOKEN",
                    "SECRET",
                    "PASSWORD",
                    "PASSPHRASE",
                    "CREDENTIAL",
                ]
                .iter()
                .any(|part| key.contains(part))
            {
                self.add(value);
            }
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
