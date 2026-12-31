use std::{io::Read, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub struct Dstack {
    http: Client,
}

impl Dstack {
    pub fn new(socket: &Path) -> Result<Self> {
        Ok(Self {
            http: Client::builder()
                .unix_socket(socket.to_path_buf())
                .timeout(Duration::from_secs(10))
                .build()?,
        })
    }

    fn call(&self, method: &str, body: Value) -> Result<Value> {
        let result = (|| {
            let response = self
                .http
                .post(format!("http://localhost/v1/{method}"))
                .json(&body)
                .send()?;
            let status = response.status();
            let mut raw = Zeroizing::new(Vec::new());
            response.take(16 << 20).read_to_end(&mut raw)?;
            ensure!(
                status.as_u16() == 200,
                "HTTP {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&raw[..raw.len().min(300)])
            );
            Ok(serde_json::from_slice(&raw)?)
        })();
        result.with_context(|| format!("dstack {method}"))
    }

    pub fn key(&self, domain: &str, algorithm: &str) -> Result<Zeroizing<Vec<u8>>> {
        let mut value = self.call("GetKey", json!({"domain":domain,"algorithm":algorithm}))?;
        let key = match value["key"].take() {
            Value::String(key) => Zeroizing::new(key),
            _ => Zeroizing::new(String::new()),
        };
        let mut decoded =
            Zeroizing::new(hex::decode(key.as_bytes()).context("dstack GetKey: key is not hex")?);
        ensure!(
            decoded.len() >= 32,
            "dstack GetKey: key is {} bytes",
            decoded.len()
        );
        decoded.truncate(32);
        Ok(decoded)
    }
}
