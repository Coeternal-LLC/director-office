//! Private, versioned protocol on anonymous pipes. No network listener.
//! At most four supplier operations may be in flight. The reader continues
//! to accept withdrawal evidence while a supplier is taking its time.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    io::{self, BufRead, Read, Write},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    v: u8,
    id: u64,
    op: String,
    args: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    data: PathBuf,
    charter: PathBuf,
    service: Value,
    signer_socket: Option<PathBuf>,
    checkpoint: Option<PathBuf>,
    bootstrap: Option<String>,
    gateway_secret: Option<String>,
    commerce: Option<Value>,
    controls: Option<operations::Settings>,
    controls_path: Option<PathBuf>,
}

struct Session {
    sales: Option<sale::Commerce>,
    controls: Option<operations::Settings>,
    core: Arc<Core>,
    gateway: OnceLock<gateway::Gateway>,
    secret: Option<Zeroizing<String>>,
    inflight: AtomicUsize,
}

impl Session {
    fn start(args: Value) -> Result<Self> {
        let cfg: Config = serde_json::from_value(args)?;
        ensure!(
            cfg.commerce
                .as_ref()
                .is_none_or(|c| cfg.signer_socket.is_some()
                    && c["socket"].as_str().map(Path::new) == cfg.signer_socket.as_deref()),
            "invalid commerce signer"
        );
        let enabled = cfg.service["gateway"].is_object();
        ensure!(
            enabled == cfg.gateway_secret.is_some()
                && (!enabled || cfg.checkpoint.is_some())
                && (cfg.checkpoint.is_none() || cfg.signer_socket.is_some()),
            "invalid gateway settings"
        );
        if let Some(policy) = &cfg.controls {
            ensure!(cfg.checkpoint.is_some(), "operations need recovery state");
            policy.validate()?;
        }
        ensure!(
            cfg.controls.is_some() == cfg.controls_path.is_some(),
            "missing policy file"
        );
        let secret = cfg.gateway_secret.map(Zeroizing::new);
        let store = Store::open_writer(
            &cfg.data,
            cfg.checkpoint.as_deref(),
            cfg.bootstrap.as_deref(),
        )?;
        let guard = private::Guard::default();
        if let Some(value) = &secret {
            guard.add(value.to_string());
        }
        let signer = if let Some(socket) = cfg.signer_socket {
            let seed = dstack::Dstack::new(&socket)?
                .key("coeternal/company/entry-signing/v1", "ed25519")?;
            guard.add_bytes(&seed);
            let path = cfg
                .data
                .join("keys")
                .join(format!("{}.sk", signing::SLH_DSA));
            ensure!(
                store.len() == 0 || path.is_file(),
                "missing original signer"
            );
            let key = signing::load_or_create_slh(&path)?;
            guard.add_bytes(&Zeroizing::new(key.to_vec()));
            Some(Signer::new(&seed, key)?)
        } else {
            None
        };
        ensure!(
            cfg.checkpoint.is_none() || signer.is_some(),
            "unsigned checkpoint"
        );
        if let Some(policy) = &cfg.controls {
            policy.separate(&signer.as_ref().context("no signer")?.public_keys()?[0].public_key)?;
        }
        let core = Arc::new(Core {
            brake: cfg
                .controls_path
                .map(|p| (p, str(&cfg.service["controls_sha256"]).to_owned())),
            lock: Mutex::new(()),
            store,
            signer,
            charter: cfg.charter,
            service: cfg.service,
            guard,
        });
        let history = core.store.checked_all()?;
        ensure!(
            cfg.controls.is_some()
                || history
                    .iter()
                    .all(|r| r["system"] != "operations"
                        && r["service"]["controls_sha256"].is_null()),
            "cannot drop controls"
        );
        if core.signer.is_some() && !history.is_empty() {
            core.gateway_validate()?;
        } else {
            ensure!(
                history.iter().all(|e| e["signatures"] == json!([]))
                    && entry::verify_chain(&history, false).is_empty(),
                "invalid unsigned journal"
            );
        }
        Ok(Self {
            controls: cfg.controls,
            sales: cfg
                .commerce
                .map(|p| sale::Commerce::open(&cfg.data, p))
                .transpose()?,
            core,
            gateway: OnceLock::new(),
            secret,
            inflight: AtomicUsize::new(0),
        })
    }
    fn execute(&self, m: Message) -> Result<Value> {
        let result = self.process(m);
        // A gateway denial or unknown outcome is an Ok envelope too.
        if !self.core.store.healthy() || self.sales.as_ref().is_some_and(|s| !s.healthy()) {
            // A failed checkpoint can leave a durable suffix. Closing the pipe
            // makes every in-flight request unconfirmed, never a safe refusal.
            std::process::exit(1);
        }
        result
    }

    fn process(&self, m: Message) -> Result<Value> {
        let a = m.args;
        let seq = || {
            a["seq"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .context("missing sequence")
        };
        let gate = || self.gateway.get().context("access off");
        match m.op.as_str() {
            "append" => self.core.record(a),
            "operation" => self
                .controls
                .as_ref()
                .context("operations off")?
                .execute(&self.core, &a),
            "commerce" => self
                .sales
                .as_ref()
                .context("commerce off")?
                .call(&self.core, &a),
            "obligations" => mandate::inspect(a),
            "calendar_tool" => self.core.calendar_tool(str(&a["intent_sha256"])),
            "read" => {
                let (rows, length) = self.core.store.read_page(seq()?, 64, 8 << 20)?;
                Ok(json!({"rows":rows,"length":length}))
            }
            "gateway_ready" => {
                ensure!(
                    self.core.service["gateway"].is_object(),
                    "unconfigured gateway"
                );
                let secret = self.secret.clone().context("missing gateway credential")?;
                let g = gateway::Gateway::new(
                    self.core.clone(),
                    str(&a["origin"]),
                    str(&a["account"]),
                    secret,
                    Path::new(str(&a["dispatch"])),
                )?;
                ensure!(g.scopes() == self.core.service["gateway"], "route mismatch");
                ensure!(self.gateway.set(g).is_ok(), "duplicate gateway");
                Ok(Value::Null)
            }
            "gateway_check" => {
                gate()?.check(&a)?;
                Ok(Value::Null)
            }
            "gateway_outstanding" => Ok(serde_json::to_value(gate()?.outstanding()?)?),
            "gateway_reconcile" => gate()?.reconcile(seq()?),
            "gateway_request" => {
                let body = match a.get("body") {
                    Some(Value::Null) => None,
                    Some(Value::String(encoded)) => Some(STANDARD.decode(encoded)?),
                    _ => anyhow::bail!("invalid body"),
                };
                let (status, reply) = gate()?
                    .request(seq()?, str(&a["bearer"]), body)
                    .unwrap_or_else(|_| (403, json!({"error":"no current unused approval"})));
                Ok(json!({"status":status,"reply":reply}))
            }
            _ => anyhow::bail!("unknown operation"),
        }
    }
}
// Standalone inspection has no writer or private configuration. A supplied
// log must be a signed prefix. A seed on its own is a preview only.
fn inspect_calendar(args: Value) -> Result<Value> {
    let seed = &args["seed"];
    let date = str(&args["date"]);
    let today: chrono::NaiveDate = date.parse()?;
    ensure!(today.to_string() == date, "invalid calendar date");
    let mut view = match args.get("history") {
        Some(Value::Null) => calendar::preview(seed, today)?,
        Some(Value::Array(rows)) if !rows.is_empty() => {
            ensure!(
                entry::verify_chain(rows, true).is_empty(),
                "unverified calendar history"
            );
            let mut view = calendar::Calendar::replay(seed, rows)?.list_obligations(today)?;
            view["log_head"] = rows.last().context("empty history")?["entry_sha256"].clone();
            view
        }
        _ => anyhow::bail!("missing signed history"),
    };
    view["seed_hash"] = jcs::hash(seed)?.into();
    Ok(view)
}
fn answer(id: u64, result: Result<Value>) -> io::Result<()> {
    // No error string may contain request data or credentials.
    let frame = match result {
        Ok(value) => json!({"v":1,"id":id,"ok":true,"value":value}),
        Err(_) => json!({"v":1,"id":id,"ok":false}),
    };
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &frame)?;
    out.write_all(b"\n")?;
    out.flush()
}
pub fn serve() -> Result<()> {
    const LIMIT: u64 = 32 << 20;
    let mut input = io::stdin().lock();
    let mut current: Option<Arc<Session>> = None;
    loop {
        let mut buf = Zeroizing::new(Vec::new());
        if input.by_ref().take(LIMIT + 1).read_until(b'\n', &mut buf)? == 0 {
            return Ok(());
        }
        ensure!(
            buf.len() <= LIMIT as usize && buf.ends_with(b"\n"),
            "invalid frame"
        );
        let m: Message = serde_json::from_value(jcs::decode(&buf)?)?;
        let id = m.id;
        ensure!(m.v == 1, "unsupported protocol");
        if current.is_none() {
            if m.op == "obligations" {
                answer(id, mandate::inspect(m.args))?;
                return Ok(());
            }
            if m.op == "calendar" {
                answer(id, inspect_calendar(m.args))?;
                return Ok(());
            }
            ensure!(m.op == "open", "expected startup");
            let Ok(session) = Session::start(m.args) else {
                answer(id, Err(anyhow::anyhow!("startup")))?;
                return Ok(());
            };
            answer(id, session.core.keys())?;
            current = Some(Arc::new(session));
            continue;
        }
        let session = Arc::clone(current.as_ref().unwrap());
        if matches!(m.op.as_str(), "gateway_request" | "gateway_reconcile")
            || (m.op == "operation" && m.args["mode"] == "reserve")
        {
            if session.inflight.fetch_add(1, Ordering::SeqCst) >= 4 {
                session.inflight.fetch_sub(1, Ordering::SeqCst);
                answer(id, Err(anyhow::anyhow!("busy")))?;
                continue;
            }
            std::thread::spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| session.execute(m)))
                        .unwrap_or_else(|_| std::process::exit(1));
                session.inflight.fetch_sub(1, Ordering::SeqCst);
                if answer(id, result).is_err() {
                    std::process::exit(1)
                }
            });
        } else {
            answer(id, session.execute(m))?;
        }
    }
}
