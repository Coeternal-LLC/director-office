"use strict";
const byId = id => document.getElementById(id);
const result = byId("result");
const form = byId("checkout");
const link = byId("status-link");
const message = byId("message");
const failure = "We could not confirm this order. Check its status before trying again.";
function line(tag, text) {
  const el = document.createElement(tag);
  el.textContent = text;
  result.append(el);
}
async function post(path, data) {
  const response = await fetch(path, {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify(data), credentials:"omit", redirect:"error", cache:"no-store"
  });
  if (!response.ok) throw new Error("unavailable");
  return response.json();
}
function show(data) {
  message.textContent = "";
  result.replaceChildren();
  const r = data.receipt;
  line("h2", r.title);
  line("p", "Order " + r.order_id + " · " + data.status);
  if (data.status === "awaiting payment" && data.invoice) {
    const i = data.invoice;
    line("h3", "Test payment only");
    line("p", "Send exactly " + i.pay.amount + " on Base Sepolia before " + i.expires_at + ".");
    line("pre", i.pay.to);
    line("p", "Test token contract " + i.pay.token);
  }
  if (data.status === "checkout requires reconciliation" || data.status === "checkout status unavailable") {
    line("p", "Do not pay or place another order until the seller confirms the outcome.");
  }
  const price = (r.price_cents / 100).toFixed(2);
  line("strong", price + " " + r.currency);
  line("pre", r.terms);
  if (r.payment_until) {
    line("p", data.status === "expired" ? "This hold expired. Do not pay." :
      "Payment deadline " + new Date(r.payment_until * 1000).toISOString() + ".");
  }
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Signed receipt";
  const raw = document.createElement("pre");
  raw.textContent = JSON.stringify({receipt:r,signature:data.signature},null,2);
  details.append(summary,raw);
  result.append(details);
}
if (form) {
  const random = crypto.getRandomValues(new Uint8Array(32));
  const token = Array.from(random, b => b.toString(16).padStart(2, "0")).join("");
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(form));
    const customer = Object.hasOwn(fields,"inscription")
      ? {inscription:fields.inscription}
      : {email:fields.email,address_to:{
          first_name:fields.first_name,last_name:fields.last_name,country:"US",region:fields.region.toUpperCase(),
          address1:fields.address1,address2:fields.address2,city:fields.city,zip:fields.zip
        }};
    const button = byId("submit");
    button.disabled = true;
    link.href = "/order#" + token;
    byId("save").hidden = false;
    message.textContent = "Sending order…";
    try {
      const data = await post("/orders", {
        sku:form.dataset.sku, offer_sha256:form.dataset.offer, token,
        agreed:byId("agree").checked, customer
      });
      form.reset();
      form.hidden = true;
      show(data);
      history.replaceState(null,"",link.href);
      byId("save").scrollIntoView();
    } catch {
      message.textContent = failure;
      button.disabled = false;
    }
  });
} else {
  const token = location.hash.slice(1);
  if (/^[0-9a-f]{64}$/.test(token)) {
    message.textContent = "Looking up order…";
    post("/status",{token}).then(show).catch(() => {
      message.textContent = "Order unavailable. Check your private link or contact the seller.";
    });
  } else {
    message.textContent = "Open the full private link you saved at checkout.";
  }
}
