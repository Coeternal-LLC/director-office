//! The Go application owns ingress, control requests and recovery scheduling.
//! This module owns the final authorization, durable reservation, private
//! Caddy dispatch and receipt verification. No token or reservation crosses
//! the return boundary. The transport accepts only the local supplier fixture.
mod expiry;
mod journal;

use crate::{Core, jcs, str};
use anyhow::{Context, Result, ensure};
use journal::{Act, Outcome};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const DISPATCH: &str = "http://office-dispatch.invalid";
const LIMIT: usize = 4096;

fn label(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn check_draft_body(account: &str, body: &Value) -> Result<()> {
    ensure!(
        body.as_object().is_some_and(|o| o.len() == 4)
            && body["shop"] == account
            && label(str(&body["artwork"]))
            && body["publish"] == false
            && body["variants"].as_array().is_some_and(
                |v| (1..=32).contains(&v.len()) && v.iter().all(|item| label(str(item)))
            )
            && jcs::encode(body)?.len() <= LIMIT,
        "unsupported draft"
    );
    Ok(())
}

struct Route {
    scope: Value,
    hash: String,
}

impl Route {
    fn new(origin: &str, account: &str, method: &str, path: &str) -> Result<Self> {
        let scope = json!({"schema":"office-supplier/v1","account":account,
            "origin":origin,"method":method,"path":path});
        Ok(Self {
            hash: jcs::hash(&scope)?,
            scope,
        })
    }

    fn describe(&self) -> Value {
        json!({"scope":self.scope,"scope_sha256":self.hash})
    }
}

pub struct Gateway {
    core: Arc<Core>,
    boot: usize,
    lookup: Mutex<()>,
    client: Client,
    secret: Zeroizing<String>,
    catalog: Route,
    draft: Route,
}

impl Gateway {
    /// Configure once at boot. The same trusted configuration must also bind
    /// Caddy to this origin and to this private socket. The Manager cannot
    /// select either the dispatch destination or the supplier credential.
    pub fn new(
        core: Arc<Core>,
        origin: &str,
        account: &str,
        supplier_bearer: Zeroizing<String>,
        dispatch: &Path,
    ) -> Result<Self> {
        let port: u16 = origin
            .strip_prefix("http://127.0.0.1:")
            .context("expected a loopback fixture origin")?
            .parse()?;
        ensure!(
            port != 0 && origin == format!("http://127.0.0.1:{port}"),
            "expected a canonical loopback fixture origin"
        );
        ensure!(label(account), "invalid account");
        ensure!(
            (16..=4096).contains(&supplier_bearer.len())
                && !origin.contains(supplier_bearer.as_str())
                && !account.contains(supplier_bearer.as_str()),
            "invalid supplier credential"
        );
        let parent = fs::symlink_metadata(dispatch.parent().context("missing socket directory")?)?;
        let meta = fs::symlink_metadata(dispatch)?;
        ensure!(
            dispatch.is_absolute()
                && parent.is_dir()
                && parent.permissions().mode() & 0o777 == 0o700
                && meta.file_type().is_socket()
                && meta.permissions().mode() & 0o777 == 0o600,
            "expected private Caddy dispatch socket"
        );
        let client = Client::builder()
            .http1_only()
            .no_gzip()
            .no_proxy()
            .unix_socket(dispatch.to_owned())
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self {
            boot: core.gateway_validate()?,
            core,
            lookup: Mutex::new(()),
            catalog: Route::new(origin, account, "GET", "/catalog")?,
            draft: Route::new(origin, account, "POST", "/draft")?,
            client,
            secret: supplier_bearer,
        })
    }

    pub fn scopes(&self) -> Value {
        json!({"catalog":self.catalog.describe(),"draft":self.draft.describe()})
    }

    /// Check public proposal fields before use in a Director request.
    pub fn check(&self, proposal: &Value) -> Result<()> {
        journal::check_proposal(proposal)?;
        if proposal["kind"] == "gateway_grant" {
            if proposal["scope"] == self.draft.scope {
                check_draft_body(str(&self.draft.scope["account"]), &proposal["body"])?;
            } else {
                ensure!(
                    proposal["scope"] == self.catalog.scope
                        && proposal["operation_id"].is_null()
                        && proposal["body"].is_null()
                        && proposal["body_sha256"].is_null(),
                    "wrong read scope"
                );
            }
        }
        Ok(())
    }

    /// None requests the catalog. Some contains the original bytes for an
    /// unpublished draft. An error before reservation is a client denial.
    pub fn request(
        &self,
        authorization_seq: usize,
        manager_bearer: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Value)> {
        ensure!(
            journal::digest(manager_bearer) && manager_bearer != self.secret.as_str(),
            "invalid Manager bearer"
        );
        let route = match &body {
            Some(bytes) => {
                ensure!((1..=LIMIT).contains(&bytes.len()), "invalid draft length");
                &self.draft
            }
            None => &self.catalog,
        };
        let holder = jcs::sha256(manager_bearer.as_bytes());
        let reservation =
            self.core
                .gateway_reserve(authorization_seq, &route.scope, &holder, body)?;
        let seq = reservation.seq();
        let outcome = reservation.dispatch(|act| {
            self.fetch(match act {
                Act::Catalog => self.client.get(format!("{DISPATCH}/catalog")),
                Act::Draft { operation_id, body } => self
                    .client
                    .post(format!("{DISPATCH}/draft"))
                    .header("Idempotency-Key", operation_id)
                    .header("Content-Type", "application/json")
                    .body(body),
            })
        });
        Ok(match outcome {
            Outcome::Success { reply, .. } => (200, json!({"intent_seq":seq,"result":reply})),
            Outcome::Withheld => (403, json!({"intent_seq":seq,"status":"withheld"})),
            Outcome::Unknown => (
                502,
                json!({"intent_seq":seq,"status":"unknown","retry":false}),
            ),
        })
    }

    pub fn outstanding(&self) -> Result<Vec<usize>> {
        self.core.gateway_outstanding(&self.draft.hash, self.boot)
    }

    /// Only this receipt read can close a pending draft after restart.
    pub fn reconcile(&self, seq: usize) -> Result<Value> {
        let _lock = self
            .lookup
            .lock()
            .map_err(|_| anyhow::anyhow!("lookup unavailable"))?;
        let pending = self
            .core
            .gateway_pending(seq, &self.draft.scope, self.boot)?;
        let id = pending.operation_id();
        let receipt = self.fetch(self.client.get(format!("{DISPATCH}/receipts/{id}")))?;
        let record = pending.confirm(&receipt)?;
        Ok(json!({"intent_seq":seq,"record_seq":record["seq"],"receipt":receipt}))
    }

    fn fetch(&self, request: RequestBuilder) -> Result<Value> {
        let response = request.send()?;
        ensure!(
            matches!(response.status().as_u16(), 200 | 201),
            "unconfirmed supplier outcome"
        );
        let mut raw = Zeroizing::new(Vec::new());
        response.take(65537).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 65536, "supplier reply too large");
        let reply = jcs::decode(&raw)?;
        ensure!(
            reply.is_object() && !jcs::text(&reply)?.contains(self.secret.as_str()),
            "invalid supplier reply"
        );
        Ok(reply)
    }
}
