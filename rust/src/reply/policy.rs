//! Validation independent of the Go preview. Scope and draft use the
//! original signature domains. A positive content check is only a filter.
use super::*;
use ssh_key::{Algorithm, PublicKey};

pub(super) fn slug(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

// A conservative subset intentionally excludes display names, quoted local
// parts, aliases with spaces and internationalized addresses. No normalization.
fn address(s: &str) -> bool {
    let Some((user, host)) = s.split_once('@') else {
        return false;
    };
    s.len() <= 254
        && domain(host)
        && (1..=64).contains(&user.len())
        && !user.starts_with('.')
        && !user.ends_with('.')
        && !user.contains("..")
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
}

pub(super) fn thread_id(s: &str) -> bool {
    let Some(v) = s.strip_prefix('<').and_then(|v| v.strip_suffix('>')) else {
        return false;
    };
    let Some((local, host)) = v.split_once('@') else {
        return false;
    };
    (1..=200).contains(&local.len())
        && domain(host)
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-=".contains(&b))
}

// Conservative additional checks for narrowly assigned support. The scope
// writer must independently review both texts for context and disclosure.
fn plain(text: &str) -> Result<()> {
    ensure!(
        !text.trim().is_empty()
            && text.len() <= 4000
            && text.chars().all(|c| matches!(c, '\n' | '\t')
                || (!c.is_control()
                    && !matches!(c,'@'|'<'|'>'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))),
        "requires protected text review"
    );
    let lower = text.to_lowercase();
    let has = |terms: &[&str]| terms.iter().any(|s| lower.contains(s));
    ensure!(
        !has(&[
            "://",
            "www.",
            "mailto:",
            "password",
            "passcode",
            "security code",
            "token",
            "one-time",
            "login",
            "log in",
            "sign-in",
            "sign in",
            "reset",
            "recovery",
            "api key",
            "private key",
            "2fa",
            "authentication",
            "bank account",
            "wallet address",
            "wire transfer",
            "transfer funds",
            "routing number"
        ]) && !text
            .as_bytes()
            .windows(6)
            .any(|w| w.iter().all(u8::is_ascii_digit)),
        "protected data or link"
    );
    ensure!(
        !has(&[
            "waiv",
            "admission",
            "admit",
            "our fault",
            "liable",
            "liability",
            "settle",
            "guarantee",
            "promise",
            "refund issued",
            "refunded",
            "refund approved",
            "approve",
            "credit issued",
            "refund you",
            "reimburse",
            "return authorized",
            "we accept",
            "agree to",
            "we commit",
            "will pay",
            "paid you",
            "we owe",
            "discharge",
            "tracking number",
            "has shipped",
            "order shipped",
            "in transit",
            "delivered",
            "shipping exception",
            "bcc:",
            "cc:"
        ]),
        "protected decision or unverified shipment claim"
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Template {
    OrderHelp,
    ReturnHelp,
    VendorReply,
    IndividualReply,
    Shipped,
    Exception,
}
impl Template {
    fn topic(self) -> Option<&'static str> {
        match self {
            Self::OrderHelp => Some("order"),
            Self::ReturnHelp => Some("return"),
            Self::VendorReply => Some("vendor"),
            _ => None,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    recipient: String,
    signing_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    task: String,
    template: Template,
    pub(super) recipient: String,
    pub(super) message_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager: Option<Keys>,
    pub(super) case: Option<String>,
    pub(super) order_id: Option<String>,
    pub(super) evidence_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub(super) schema: String,
    pub(super) principal: String,
    pub(super) account: String,
    pub(super) sender: String,
    pub(super) holder: String,
    pub(super) revision: u64,
    observed_at: String,
    expires_at: String,
    active: bool,
    assignments: Vec<Assignment>,
}
impl Route {
    fn mailboxes(&self) -> [&str; 3] {
        [&self.support, &self.accounts, &self.notices]
    }

    pub(super) fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        ensure!(
            slug(&self.account)
                && self
                    .mailboxes()
                    .iter()
                    .all(|m| address(m) && seen.insert(m.to_ascii_lowercase())),
            "invalid account or mailboxes"
        );
        let scope = PublicKey::from_openssh(self.scope_key.trim())?;
        let fulfillment = PublicKey::from_openssh(self.fulfillment_key.trim())?;
        ensure!(
            scope.algorithm() == Algorithm::Ed25519
                && fulfillment.algorithm() == Algorithm::Ed25519
                && scope.key_data() != fulfillment.key_data()
                && self
                    .archive_recipient
                    .trim()
                    .parse::<age::pq::Recipient>()
                    .is_ok(),
            "missing or conflicting route keys"
        );
        Ok(())
    }
}

impl Scope {
    pub(super) fn assignment(
        &self,
        route: &Route,
        task: &str,
        now: DateTime<Utc>,
    ) -> Result<&Assignment> {
        let age = now - DateTime::parse_from_rfc3339(&self.observed_at)?.to_utc();
        ensure!(
            self.active
                && now < DateTime::parse_from_rfc3339(&self.expires_at)?.to_utc()
                && (Duration::zero()..=Duration::minutes(5)).contains(&age),
            "withdrawn, expired or stale scope"
        );
        let mut ids = BTreeSet::new();
        ensure!(
            self.assignments.len() <= 128
                && self.assignments.iter().all(|a| slug(&a.task)
                    && ids.insert(&a.task)
                    && address(&a.recipient)
                    && !route
                        .mailboxes()
                        .iter()
                        .any(|m| a.recipient.eq_ignore_ascii_case(m))
                    && (a.template == Template::IndividualReply) == a.manager.is_some()),
            "invalid assignments"
        );
        self.assignments
            .iter()
            .find(|a| a.task == task)
            .context("unassigned task")
    }
}

impl Assignment {
    pub(super) fn binding(&self, route: &Route, holder: &str) -> Result<String> {
        let keys = self.manager.as_ref().context("missing manager")?;
        let agent = PublicKey::from_openssh(keys.signing_key.trim())?;
        let recipient = keys
            .recipient
            .parse::<age::pq::Recipient>()
            .map_err(|_| anyhow::anyhow!("invalid recipient"))?;
        ensure!(
            self.template == Template::IndividualReply
                && self.order_id.is_none()
                && self.evidence_id.is_none()
                && self.case.as_ref().is_some_and(|s| !s.is_empty())
                && recipient.to_string() == keys.recipient
                && keys.recipient != route.archive_recipient.trim()
                && agent.algorithm() == Algorithm::Ed25519
                && agent.key_data() != PublicKey::from_openssh(route.scope_key.trim())?.key_data()
                && agent.key_data()
                    != PublicKey::from_openssh(route.fulfillment_key.trim())?.key_data(),
            "no independent holder for this task"
        );
        jcs::hash(&json!([
            "individual_reply",
            self.case,
            self.task,
            holder,
            keys,
            self.recipient
        ]))
    }

    pub(super) fn content(
        &self,
        route: &Route,
        holder: &str,
        p: &Preview<'_>,
        now: DateTime<Utc>,
    ) -> Result<(&'static str, String, Option<String>)> {
        ensure!(thread_id(p.message_id), "invalid thread");
        if self.template == Template::IndividualReply {
            let i = p.individual.as_ref().context("missing individual brief")?;
            ensure!(
                !i.brief.is_empty()
                    && i.binding == self.binding(route, holder)?
                    && now < i.expires_at
                    && matches!(p.topic, "general" | "order" | "return" | "vendor"),
                "changed or expired brief"
            );
            let key = &self.manager.as_ref().context("missing holder")?.signing_key;
            let draft = i.draft.verify(key, DRAFT)?;
            let text = draft["text"].as_str().context("missing reply")?;
            ensure!(
                draft
                    == json!({"schema":"coeternal.correspondence-draft/v1","case":p.case,"task":p.task,
                "brief":i.brief,"holder":holder,"text":text}),
                "wrong or superseded draft"
            );
            plain(text)?;
            return Ok((
                "Re: Your question for Spirit",
                text.into(),
                Some(jcs::sha256(i.draft.source.as_bytes())),
            ));
        }
        ensure!(
            p.individual.is_none() && self.template.topic() == Some(p.topic),
            "wrong reply template"
        );
        let (subject, text) = match self.template {
            Template::OrderHelp => (
                "Re: Order question",
                "Thanks for contacting Spirit. Please reply with your order reference and the item you have a question about. Leave out payment details and sign-in codes.",
            ),
            Template::ReturnHelp => (
                "Re: Return request",
                "Spirit received your return question. Please send your order reference, the item and the reason for the request. A return or refund still requires review.",
            ),
            Template::VendorReply => (
                "Re: Supplier inquiry",
                "Spirit received your inquiry. Please send the product reference, price and applicable terms for review. This request for information does not place an order.",
            ),
            _ => anyhow::bail!("unsupported reply"),
        };
        Ok((subject, text.into(), None))
    }
}
