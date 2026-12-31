//! Parse the deadline once per check. The signed proposal keeps its original
//! representation. New grants use millisecond UTC to keep the model's text
//! unambiguous to the Director and the independent public-log readers.
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;

pub(crate) struct Expiry(u64);

impl Expiry {
    pub(crate) fn read(proposal: &Value) -> Result<Self> {
        let ms = match (proposal.get("expires_at"), proposal.get("expires_ms")) {
            (Some(Value::String(text)), None) => {
                ensure!(text.len() == 24, "expected millisecond UTC expiry");
                let ms = DateTime::parse_from_rfc3339(text)?.timestamp_millis();
                let exact = DateTime::<Utc>::from_timestamp_millis(ms)
                    .context("invalid expiry")?
                    .to_rfc3339_opts(SecondsFormat::Millis, true);
                ensure!(exact == *text, "expected canonical UTC expiry");
                u64::try_from(ms)?
            }
            (None, Some(number)) => number
                .as_u64()
                .filter(|&ms| ms <= 1 << 53)
                .context("invalid millisecond expiry")?,
            _ => bail!("expected exactly one gateway expiry"),
        };
        Ok(Self(ms))
    }

    pub(crate) fn active_at(&self, now_ms: u128) -> bool {
        now_ms < u128::from(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn same_exclusive_deadline_for_old_and_new_grants() -> Result<()> {
        for proposal in [
            json!({"expires_at":"2025-01-01T00:00:00.123Z"}),
            json!({"expires_ms":1735689600123_u64}),
        ] {
            let end = Expiry::read(&proposal)?;
            assert!(end.active_at(1_735_689_600_122));
            assert!(!end.active_at(1_735_689_600_123));
            assert!(!end.active_at(1_735_689_600_124));
        }
        Ok(())
    }

    #[test]
    fn reject_ambiguous_or_rounded_expiries() {
        for proposal in [
            json!({}),
            json!({"expires_ms":1,"expires_at":null}),
            json!({"expires_ms":123,"expires_at":"1970-01-01T00:00:00.123Z"}),
            json!({"expires_ms":1.5}),
            json!({"expires_ms":(1_u64<<53)+1}),
            json!({"expires_at":"2025-01-01T00:00:00.1234Z"}),
            json!({"expires_at":"2025-01-01T00:00:00.123+00:00"}),
            json!({"expires_at":"2016-12-31T23:59:60.000Z"}),
            json!({"expires_at":"2025-02-29T00:00:00.000Z"}),
            json!({"expires_at":"1969-12-31T23:59:59.999Z"}),
        ] {
            assert!(Expiry::read(&proposal).is_err(), "{proposal}");
        }
    }
}
