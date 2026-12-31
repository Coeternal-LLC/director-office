use super::*;
use ssh_key::private::{Ed25519Keypair, KeypairData};

fn fixture() -> Result<(Book, PrivateKey, age::pq::Identity, Request, Offer)> {
    let writer = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[42; 32])),
        "",
    )?;
    let identity = age::pq::Identity::generate();
    let book = Book::new(
        "a".repeat(64),
        writer.public_key().clone(),
        private::Recipients::parse(&identity.to_public().to_string())?,
    )?;
    let q: Request = serde_json::from_value(
        json!({"sku":"print","token":"b".repeat(64),"offer_sha256":"c".repeat(64),"agreed":true,
        "customer":{"email":"buyer@example.test","address_to":{"first_name":"One","last_name":"Two","address1":"100 Test St",
            "address2":"","city":"Boston","country":"US","region":"MA","zip":"02116"}}}),
    )?;
    let o = Offer {
        scope: book.scope.clone(),
        open: true,
        expires_at: 100,
        payment_until: None,
        sku: q.sku.clone(),
        offer_sha256: q.offer_sha256.clone(),
        product_id: "item-1".into(),
        variant_id: Some(3),
        max_supply: 1,
        title: "Test print".into(),
        kind: Kind::Print,
        price_cents: 1250,
        currency: Currency::Usd,
        terms: "Test terms".into(),
    };
    Ok((book, writer, identity, q, o))
}

#[test]
fn retry_survives_replay_and_closure_without_disclosing_customer() -> Result<()> {
    let (mut book, writer, identity, mut q, mut o) = fixture()?;
    let a = book.prepare(&writer, &q, &o, 50)?;
    let row = json!(a);
    assert!(!row.to_string().contains("buyer@example.test") && !row.to_string().contains(&q.token));
    assert_eq!(json!(a.open(&identity)?), json!(q.customer));
    assert!(a.open(&age::pq::Identity::generate()).is_err());
    book.record(a, &o, 50)?;
    let mut replay = Book::new(
        book.scope.clone(),
        writer.public_key().clone(),
        private::Recipients::parse(&identity.to_public().to_string())?,
    )?;
    replay.record(serde_json::from_value(row.clone())?, &o, 50)?;
    assert!(replay.record(serde_json::from_value(row)?, &o, 50).is_err());
    o.open = false;
    let status = book.lookup(&q.token, None)?;
    assert_eq!(replay.lookup(&q.token, Some(&q))?, status);
    assert_eq!(status.unwrap().as_object().unwrap().len(), 3);
    q.agreed = false;
    assert!(replay.lookup(&q.token, Some(&q)).is_err());
    q.agreed = true;
    if let Customer::Print { email, .. } = &mut q.customer {
        email.push('x');
    }
    assert!(replay.lookup(&q.token, Some(&q)).is_err());
    assert!(replay.lookup(&"d".repeat(64), Some(&q)).is_err());
    Ok(())
}

#[test]
fn replay_requires_exact_current_terms_and_stock_follows_variant() -> Result<()> {
    let (mut book, writer, _, mut q, mut o) = fixture()?;
    assert!(book.prepare(&writer, &q, &o, 100).is_err());
    o.open = false;
    assert!(book.prepare(&writer, &q, &o, 50).is_err());
    o.open = true;
    let mut row = json!(book.prepare(&writer, &q, &o, 50)?);
    o.terms.push('!');
    assert!(
        book.record(serde_json::from_value(row.clone())?, &o, 50)
            .is_err()
    );
    row["receipt"]["terms"] = json!(o.terms);
    assert!(book.record(serde_json::from_value(row)?, &o, 50).is_err());
    let a = book.prepare(&writer, &q, &o, 50)?;
    let id = a.receipt["order_id"].as_str().unwrap().to_owned();
    book.record(a, &o, 50)?;
    let proof = "e".repeat(64);
    assert!(book.fulfill(&id, Outcome::Issued, &proof).is_err());
    book.fulfill(&id, Outcome::Shipped, &proof)?;
    assert!(book.fulfill(&id, Outcome::Shipped, &proof).is_err());
    assert_eq!(book.lookup(&q.token, None)?.unwrap()["fulfilled"], true);
    q.token = "d".repeat(64);
    q.sku = "renamed".into();
    o.sku = q.sku.clone();
    q.offer_sha256 = "e".repeat(64);
    o.offer_sha256 = q.offer_sha256.clone();
    assert!(book.prepare(&writer, &q, &o, 51).is_err());
    Ok(())
}

#[test]
fn test_certificate_never_accepts_print_data_or_usd_fulfillment() -> Result<()> {
    let (mut book, writer, _, mut q, mut o) = fixture()?;
    o.kind = Kind::Certificate;
    o.currency = Currency::TestUsdc;
    o.variant_id = None;
    assert!(book.prepare(&writer, &q, &o, 50).is_err());
    q.customer = Customer::Certificate {
        inscription: "One\nTwo".into(),
    };
    let a = book.prepare(&writer, &q, &o, 50)?;
    let id = a.receipt["order_id"].as_str().unwrap().to_owned();
    book.record(a, &o, 50)?;
    assert!(book.fulfill(&id, Outcome::Issued, &"a".repeat(64)).is_err());
    let mut invalid = json!(q);
    invalid["customer"]["email"] = json!("unexpected@example.test");
    assert!(serde_json::from_value::<Request>(invalid).is_err());
    Ok(())
}

#[test]
fn refund_needs_cancellation_and_exact_payment_even_for_equal_amounts() -> Result<()> {
    use refund::{Charge, Event::*, Sale, Stage};
    let payment = |id: &str| Charge {
        seller: "Spirit".into(),
        order: "order".into(),
        payment: id.into(),
        currency: "usd".into(),
        cents: 3500,
        terms_hash: "a".repeat(64),
    };
    let first = payment("first");
    let second = payment("second");
    let mut sent = Sale::held(payment("second"), "printed".into())?;
    assert!(sent.apply(Fulfilled("different")).is_err());
    sent.apply(Fulfilled("printed"))?;
    assert!(sent.apply(Cancelled("printed")).is_err());
    assert!(sent.apply(RefundReserved(&second)).is_err());
    assert_eq!(sent.stage(), Stage::Fulfilled);
    let mut sale = Sale::held(payment("first"), "held".into())?;
    assert!(sale.apply(RefundReserved(&first)).is_err());
    assert!(sale.apply(Cancelled("different")).is_err());
    sale.apply(Cancelled("held"))?;
    assert!(sale.apply(RefundReserved(&second)).is_err());
    sale.apply(RefundReserved(&first))?;
    assert!(sale.apply(RefundReserved(&first)).is_err());
    assert!(sale.apply(Refunded(&second)).is_err());
    assert_eq!(sale.stage(), Stage::RefundPending);
    sale.apply(Refunded(&first))?;
    assert_eq!(sale.stage(), Stage::Refunded);
    assert!(sale.apply(Refunded(&first)).is_err());
    Ok(())
}
