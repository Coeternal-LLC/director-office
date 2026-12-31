//! Go supplies only the digest of its logged intent. The writer derives
//! arguments, delegation and calendar state from its own signed prefix.
//! Previewing a change has no effect. Only the exact result can commit it.
use super::*;
use crate::{Core, jcs};
use chrono::Utc;

impl Calendar {
    /// An outstanding claim is a pointer for a reviewer, never a proof.
    /// In particular it cannot advance the recurrence or satisfy a deadline.
    pub(super) fn claim(&mut self, claim: &Value, rows: &[Value]) -> Result<()> {
        let id = str(&claim["id"]);
        let item = self.items.get_mut(id).context("unknown obligation")?;
        let due = item.next()?.context("no open occurrence")?.to_string();
        let evidence = str(&claim["evidence"]);
        let summary = str(&claim["summary"]);
        ensure!(
            claim == &json!({"id":id,"due":due,"evidence":evidence,"summary":summary})
                && (5..=500).contains(&summary.trim().chars().count())
                && item.claims.len() < 16
                && !item
                    .claims
                    .iter()
                    .any(|c| c["claim"]["evidence"] == evidence),
            "invalid or duplicate claim"
        );
        if let Some(n) = evidence.strip_prefix("seq:") {
            let seq = n.parse::<usize>()?;
            let row = rows.get(seq).context("missing evidence")?;
            let action = str(&row["action"])
                .trim()
                .trim_start_matches(approval::TOOL_PREFIX);
            ensure!(
                n == seq.to_string()
                    && entry::int(&row["seq"]) == Some(seq)
                    && row["kind"] == "result"
                    && row["outcome"] == "success"
                    && !action.is_empty()
                    && !CALENDAR_ACTIONS.contains(&action),
                "need an earlier successful non-calendar result"
            );
        } else if let Some(reference) = evidence.strip_prefix("record:operator/") {
            let (name, n) = reference
                .split_once('#')
                .context("invalid operator reference")?;
            ensure!(
                valid_id(name) && n == n.parse::<u64>()?.to_string(),
                "invalid operator reference"
            );
        } else {
            let hash = evidence
                .strip_prefix("tx:0x")
                .context("unknown evidence kind")?;
            ensure!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "invalid transaction reference"
            );
        }
        item.claims.push(
            json!({"claim":claim, "proof_required":item.fields["proof"], "status":"unverified",
                "source":item.fields["source"], "title":item.fields["title"],
                "repeat":item.fields["repeat"], "after_changes":item.changes.len()}),
        );
        Ok(())
    }

    pub(super) fn evaluate(
        &mut self,
        tool: &str,
        args: &Value,
        rows: &[Value],
        day: NaiveDate,
    ) -> Result<Value> {
        let id = str(&args["id"]);
        match tool {
            "add_obligation" => {
                self.add_obligation(args, day)?;
                Ok(json!({"obligation":self.items[id].fields}))
            }
            "update_obligation" => {
                ensure!(
                    args.get("retire").is_none(),
                    "manager cannot retire an obligation"
                );
                self.update_obligation(args, day)?;
                Ok(json!({"obligation":self.items[id].fields,"reason":args["reason"]}))
            }
            "claim_evidence" => {
                self.claim(args, rows)?;
                Ok(json!({"status":"unverified","claim":args}))
            }
            "list_obligations" => {
                ensure!(args == &json!({}), "no list filters");
                self.report(day, View::Manager)
            }
            _ => bail!("calendar tool unavailable"),
        }
    }
}

impl Core {
    pub(crate) fn calendar_tool(&self, hash: &str) -> Result<Value> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("writer unavailable"))?;
        let (intent, output) = self.calendar_locked(Utc::now().date_naive())?;
        ensure!(intent["entry_sha256"] == hash, "stale calendar request");
        Ok(output)
    }

    pub(crate) fn check_calendar_result_locked(&self, fields: &Value) -> Result<()> {
        if fields["kind"] != "result"
            || fields["outcome"] != "success"
            || !str(&fields["action"])
                .strip_prefix(approval::TOOL_PREFIX)
                .is_some_and(|tool| CALENDAR_ACTIONS.contains(&tool))
        {
            return Ok(());
        }
        let day = Utc::now().date_naive();
        let (intent, output) = self.calendar_locked(day)?;
        ensure!(
            fields["role"] == "manager"
                && fields["operation"] == intent["operation"]
                && fields["system"] == intent["system"]
                && fields["action"] == intent["action"]
                && fields["refers_to"] == json!({"seq":intent["seq"],"relation":"completes"})
                && fields["output"] == json!({"result":output})
                && chrono::DateTime::parse_from_rfc3339(str(&fields["time"]))?
                    .to_utc()
                    .date_naive()
                    == day,
            "stale or changed calendar result"
        );
        Ok(())
    }

    fn calendar_locked(&self, day: NaiveDate) -> Result<(Value, Value)> {
        ensure!(self.service["compliance"] == true, "calendar disabled");
        let (mut rows, params) = self.manager_history_locked()?;
        let intent = rows.pop().context("missing tool intent")?;
        let input = &intent["input"];
        let tool = str(&input["tool"]);
        let operation = match tool {
            "add_obligation" => "create",
            "update_obligation" | "claim_evidence" => "update",
            "list_obligations" => "read",
            _ => bail!("unsupported calendar action"),
        };
        let task_seq = entry::int(&input["task_seq"]).context("missing task")?;
        let task = rows.get(task_seq).context("unknown task")?;
        ensure!(
            intent["kind"] == "intent"
                && intent["role"] == "manager"
                && intent["service"] == self.service
                && intent["outcome"] == "pending"
                && intent["action"] == format!("{}{tool}", approval::TOOL_PREFIX)
                && intent["system"] == "compliance calendar"
                && intent["operation"] == operation
                && input.get("original").is_none()
                && input["parameters_seq"] == params.seq
                && params.seq < task_seq
                && params.tools.get(tool) == Some(&json!({}))
                && task["role"] == "manager"
                && task["kind"] == "intent"
                && task["operation"] == "run"
                && task["outcome"] == "pending"
                && task["action"] == "manager task"
                && task["input"]["operating_parameters"]["in_force"] == true
                && task["input"]["operating_parameters"]["seq"] == params.seq
                && !str(&task["input"]["manager_id"]).is_empty()
                && !rows[task_seq + 1..]
                    .iter()
                    .any(|r| r["refers_to"]["seq"] == task_seq),
            "no active delegation for this calendar intent"
        );
        let text = str(&input["arguments_text"]);
        ensure!(text.len() <= 8192, "calendar input too long");
        let args = jcs::decode(text.as_bytes())?;
        // Do not silently blend the earlier proof/retirement protocol into
        // this claim-only view. Offline inspection remains available.
        let mut cal = Calendar::replay(&json!({"obligations":[]}), &rows)?;
        ensure!(
            cal.items
                .values()
                .all(|i| !i.retired && i.proofs.is_empty()),
            "legacy closures require review"
        );
        let output = cal.evaluate(tool, &args, &rows, day)?;
        Ok((intent, output))
    }
}
