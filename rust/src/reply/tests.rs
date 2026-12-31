use super::*;
use ssh_key::{
    HashAlg, LineEnding, PrivateKey,
    private::{Ed25519Keypair, KeypairData},
};

fn key(n: u8) -> Result<PrivateKey> {
    Ok(PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[n; 32])),
        "",
    )?)
}
fn signed(n: u8, namespace: &str, value: &Value) -> Result<Signed> {
    let source = jcs::text(value)?;
    let signature = key(n)?
        .sign(namespace, HashAlg::Sha512, source.as_bytes())?
        .to_pem(LineEnding::LF)?;
    Ok(Signed { source, signature })
}
fn outbox() -> Result<Outbox> {
    Outbox::new(Route {
        account: "retail".into(),
        support: "support@spirit.test".into(),
        accounts: "accounts@spirit.test".into(),
        notices: "notices@spirit.test".into(),
        scope_key: key(1)?.public_key().to_openssh()?,
        fulfillment_key: key(2)?.public_key().to_openssh()?,
        archive_recipient: age::pq::Identity::generate().to_public().to_string(),
    })
}
fn now() -> DateTime<Utc> {
    "2033-03-04T01:59:00Z".parse().unwrap()
}
fn preview(message: &Value) -> Preview<'_> {
    Preview {
        task: "returns",
        case: "private-id",
        sender: "buyer@example.test",
        message_id: "<item-1@example.test>",
        topic: "return",
        message,
        individual: None,
    }
}
fn message() -> Value {
    json!({"from":"support@spirit.test","to":["buyer@example.test"],"subject":"Re: Return request",
        "headers":{"In-Reply-To":"<item-1@example.test>"},
        "text":"Spirit received your return question. Please send your order reference, the item and the reason for the request. A return or refund still requires review."})
}
fn scope(message: &Value) -> Result<Value> {
    Ok(
        json!({"schema":"coeternal.correspondence-scope/v1","principal":"Spirit","account":"retail",
        "sender":"support@spirit.test","holder":"current-holder","revision":1,
        "observed_at":now().to_rfc3339(),"expires_at":"2033-03-06T00:00:00Z","active":true,
        "assignments":[{"task":"returns","case":"private-id","template":"return_help",
            "message_sha256":jcs::hash(message)?,"recipient":"buyer@example.test"}]}),
    )
}

#[test]
fn individual_requires_latest_brief_independent_signature_and_exact_go_preview() -> Result<()> {
    let mut b = outbox()?;
    let mut msg = message();
    msg["subject"] = json!("Re: Your question for Spirit");
    msg["text"] = json!("What happened to the shirt?");
    // Shared with go/internal/correspondence/draft_test.go.
    assert_eq!(
        jcs::hash(&msg)?,
        "a8b43b6cc7960dc44129ec9917ce092e068940c2fbd86b4fea86a9d972abb2c6"
    );
    let mut s = scope(&msg)?;
    let a = &mut s["assignments"][0];
    a["template"] = json!("individual_reply");
    a["message_sha256"] = Value::Null;
    a["manager"] = json!({"recipient":age::pq::Identity::generate().to_public().to_string(),"signing_key":key(3)?.public_key().to_openssh()?});
    b.observe(&signed(1, SCOPE, &s)?)?;
    let binding = b.brief_binding("returns", now())?;
    assert!(b.reserve(&preview(&msg), now()).is_err());
    s["revision"] = json!(2);
    s["assignments"][0]["message_sha256"] = json!(jcs::hash(&msg)?);
    b.observe(&signed(1, SCOPE, &s)?)?;
    let d = json!({"schema":"coeternal.correspondence-draft/v1","case":"private-id","task":"returns",
        "brief":"brief-id","holder":"current-holder","text":msg["text"]});
    let draft = signed(3, DRAFT, &d)?;
    let other = signed(1, DRAFT, &d)?;
    let mut p = preview(&msg);
    p.individual = Some(Individual {
        brief: "brief-id",
        binding: &binding,
        expires_at: now() + Duration::minutes(1),
        draft: &other,
    });
    assert!(b.reserve(&p, now()).is_err());
    p.individual.as_mut().unwrap().draft = &draft;
    p.individual.as_mut().unwrap().brief = "new-brief";
    assert!(b.reserve(&p, now()).is_err());
    p.individual.as_mut().unwrap().brief = "brief-id";
    assert!(b.reserve(&p, now() + Duration::minutes(1)).is_err());
    let Decision::Reserve(first) = b.reserve(&p, now())? else {
        panic!()
    };
    assert_eq!(
        b.recheck(first, &signed(1, SCOPE, &s)?, &p, now())?,
        "mail-v1-b5491b43683339a435741533031423e6d4bb8b3e233b4e60493afe43310e2293"
    );
    Ok(())
}

#[test]
fn withdrawal_after_reservation_stops_recheck_and_pins_the_head() -> Result<()> {
    let mut b = outbox()?;
    let msg = message();
    let mut s = scope(&msg)?;
    let p = preview(&msg);
    let active = signed(1, SCOPE, &s)?;
    b.observe(&active)?;
    let Decision::Reserve(first) = b.reserve(&p, now())? else {
        panic!()
    };
    s["revision"] = json!(2);
    s["active"] = json!(false);
    assert!(b.recheck(first, &signed(1, SCOPE, &s)?, &p, now()).is_err());
    assert!(b.observe(&active).is_err());
    s["active"] = json!(true);
    assert!(b.observe(&signed(1, SCOPE, &s)?).is_err());
    assert!(b.reserve(&p, now()).is_err());
    b.confirm("returns", "provider-1")?;
    assert!(b.confirm("returns", "other").is_err());
    s["revision"] = json!(3);
    b.observe(&signed(1, SCOPE, &s)?)?;
    assert!(matches!(b.reserve(&p, now())?, Decision::Accepted));
    Ok(())
}

#[test]
fn identical_thread_under_another_task_cannot_restart_the_retry_window() -> Result<()> {
    let msg = message();
    let mut s = scope(&msg)?;
    let mut p = preview(&msg);
    let mut b = outbox()?;
    b.observe(&signed(1, SCOPE, &s)?)?;
    let Decision::Reserve(first) = b.reserve(&p, now())? else {
        panic!()
    };
    let k = b.recheck(first, &signed(1, SCOPE, &s)?, &p, now())?;
    let Decision::Retry(retry) = b.reserve(&p, now())? else {
        panic!()
    };
    assert_eq!(k, b.recheck(retry, &signed(1, SCOPE, &s)?, &p, now())?);
    s["revision"] = json!(2);
    s["assignments"][0]["task"] = json!("other-task");
    b.observe(&signed(1, SCOPE, &s)?)?;
    p.task = "other-task";
    assert!(b.reserve(&p, now()).is_err());
    let late = now() + Duration::hours(24);
    p.task = "returns";
    s["revision"] = json!(3);
    s["assignments"][0]["task"] = json!(p.task);
    s["observed_at"] = json!(late.to_rfc3339());
    b.observe(&signed(1, SCOPE, &s)?)?;
    assert!(matches!(b.reserve(&p, late)?, Decision::Reconcile));
    Ok(())
}

#[test]
fn exact_review_does_not_grant_extra_headers_or_another_thread() -> Result<()> {
    let mut msg = message();
    msg["bcc"] = json!(["unassigned@example.test"]);
    let mut s = scope(&msg)?;
    let mut b = outbox()?;
    assert!(b.observe(&signed(2, SCOPE, &s)?).is_err());
    b.observe(&signed(1, SCOPE, &s)?)?;
    assert!(b.reserve(&preview(&msg), now()).is_err());
    let msg = message();
    s = scope(&msg)?;
    s["revision"] = json!(2);
    b.observe(&signed(1, SCOPE, &s)?)?;
    let mut p = preview(&msg);
    p.message_id = "<new@example.test>";
    assert!(b.reserve(&p, now()).is_err());
    assert!(
        b.reserve(&preview(&msg), now() + Duration::minutes(6))
            .is_err()
    );
    Ok(())
}

#[test]
fn signed_scope_cannot_send_to_an_office_mailbox_or_pin_its_own_reviewer() -> Result<()> {
    let mut b = outbox()?;
    let mut msg = message();
    msg["to"] = json!(["ACCOUNTS@spirit.test"]);
    let mut s = scope(&msg)?;
    s["assignments"][0]["recipient"] = msg["to"][0].clone();
    b.observe(&signed(1, SCOPE, &s)?)?;
    let mut p = preview(&msg);
    p.sender = "ACCOUNTS@spirit.test";
    assert!(b.reserve(&p, now()).is_err());
    let mut s = scope(&message())?;
    s["revision"] = json!(2);
    let a = &mut s["assignments"][0];
    a["template"] = json!("individual_reply");
    a["message_sha256"] = Value::Null;
    a["manager"] = json!({"recipient":age::pq::Identity::generate().to_public().to_string(),
        "signing_key":format!("{} manager",key(1)?.public_key().to_openssh()?)});
    b.observe(&signed(1, SCOPE, &s)?)?;
    assert!(b.brief_binding("returns", now()).is_err());
    Ok(())
}

#[test]
fn replay_preserves_unknown_and_acceptance_across_restart() -> Result<()> {
    let msg = message();
    let grant = signed(1, SCOPE, &scope(&msg)?)?;
    let p = preview(&msg);
    let replay = || -> Result<Outbox> {
        let mut b = outbox()?;
        b.observe(&grant)?;
        assert!(matches!(b.reserve(&p, now())?, Decision::Reserve(_)));
        Ok(b)
    };
    let mut b = replay()?;
    let Decision::Retry(retry) = b.reserve(&p, now())? else {
        panic!()
    };
    let mut bad = signed(1, SCOPE, &scope(&msg)?)?;
    bad.source.push(' ');
    assert!(b.recheck(retry, &bad, &p, now()).is_err());
    assert!(b.reserve(&p, now()).is_err());
    let mut restarted = replay()?;
    restarted.confirm("returns", "provider-1")?;
    assert!(matches!(restarted.reserve(&p, now())?, Decision::Accepted));
    Ok(())
}
