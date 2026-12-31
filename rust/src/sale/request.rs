//! Private checkout input. Neither these fields nor the raw status token
//! are part of an Accepted record.
use super::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn text(value: &str, max: usize) -> Result<()> {
    ensure!(
        !value.trim().is_empty()
            && value.chars().count() <= max
            && value.chars().all(|c| !c.is_control()
                && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "missing or invalid customer field"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub first_name: String,
    pub last_name: String,
    pub country: String,
    pub region: String,
    pub address1: String,
    pub address2: String,
    pub city: String,
    pub zip: String,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Customer {
    Print { email: String, address_to: Address },
    Certificate { inscription: String },
}

impl Customer {
    pub fn validate(&self, kind: Kind) -> Result<()> {
        match (self, kind) {
            (Self::Certificate { inscription }, Kind::Certificate) => {
                ensure!(
                    !inscription.trim().is_empty()
                        && inscription.chars().count() <= 280
                        && inscription.chars().all(|c| c == '\n' || !c.is_control()),
                    "invalid inscription"
                );
                Ok(())
            }
            (
                Self::Print {
                    email,
                    address_to: a,
                },
                Kind::Print,
            ) => {
                text(email, 254)?;
                let (user, domain) = email.split_once('@').context("email")?;
                ensure!(
                    !user.is_empty()
                        && !domain.contains('@')
                        && domain.contains('.')
                        && domain.split('.').all(|s| !s.is_empty())
                        && !email.chars().any(char::is_whitespace),
                    "invalid email"
                );
                for v in [&a.first_name, &a.last_name, &a.address1, &a.city] {
                    text(v, 100)?;
                }
                if !a.address2.is_empty() {
                    text(&a.address2, 100)?;
                }
                // Intake only. An address passing these checks is not a
                // carrier quote, proof of residence or a deliverability check.
                const REGIONS: &str = "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY AS GU MP PR VI AA AE AP";
                ensure!(
                    a.country == "US" && REGIONS.split_whitespace().any(|r| r == a.region),
                    "US address required"
                );
                ensure!(
                    matches!(a.zip.len(), 5 | 10)
                        && a.zip.bytes().enumerate().all(|(i, c)| if i == 5 {
                            c == b'-'
                        } else {
                            c.is_ascii_digit()
                        }),
                    "invalid ZIP code"
                );
                Ok(())
            }
            _ => anyhow::bail!("wrong customer fields for product"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub sku: String,
    pub offer_sha256: String,
    pub token: String,
    pub agreed: bool,
    pub customer: Customer,
}

pub(super) fn token_digest(token: &str) -> Result<String> {
    ensure!(hex_id(token, 64), "invalid order capability");
    Ok(jcs::sha256(
        format!("coeternal-storefront-status-v1/{token}").as_bytes(),
    ))
}

impl Request {
    pub(super) fn tag(&self) -> Result<Hmac<Sha256>> {
        let data = jcs::encode(&json!([
            self.sku,
            self.offer_sha256,
            self.agreed,
            self.customer
        ]))?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.token.as_bytes())?;
        mac.update(&data);
        Ok(mac)
    }
}
