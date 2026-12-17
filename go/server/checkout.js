"use strict";
// The checkout page for one printed product (wallet.go): place the order, have the buyer's wallet
// sign its payment, hand the signature to the office, then follow the order.
const el = id => document.getElementById(id);
const product = new URL(location.href).searchParams.get("product");
const key = "coeternal-order:" + product;
const CHAIN = {chainId: "0x14a34", chainName: "Base Sepolia", rpcUrls: ["https://sepolia.base.org"],
  nativeCurrency: {name: "Ether", symbol: "ETH", decimals: 18}, blockExplorerUrls: ["https://sepolia.basescan.org"]};
const TEXT = {
  "awaiting payment": "This order is waiting for payment.",
  "paid": "Payment received. Placing the order with our printer.",
  "on hold": "Payment received. Our printer has the order, on hold: this is a test store, so it is not printed.",
  "needs a person": "Something went wrong with this order. It is in our public log as needing a person, who will sort it out or refund you.",
  "resolved": "This order has been settled by our staff.",
  "expired": "This order expired before it was paid. You can place a new one.",
};
let account = ""; // the buyer's wallet, once it is connected
let order = JSON.parse(sessionStorage.getItem(key) || "null");
const status = t => { el("status").textContent = t; };

async function answer(r) {
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(body.detail || "The shop answered " + r.status + ".");
  return body;
}

function show() {
  el("order").textContent = order ? "Order " + order.order_id + ". Keep this number." : "";
  el("shipping").hidden = !!order;
  el("check").hidden = !order;
}

// check reads the order. It returns true while there is something for the buyer to pay.
async function check() {
  const v = await answer(await fetch("/shop/orders/" + order.order_id));
  const unpaid = v.status === "awaiting payment", sent = unpaid && v.payment && v.payment.state;
  // Anyone can hand in a payment for an order, so one that is used up stops only the wallet that signed it.
  const used = sent === "already used", mine = used && v.payment.payer.toLowerCase() === account;
  status(sent === "submitted" || sent === "settled" ? "Payment sent. Waiting for the chain to confirm it."
    : mine ? "Your signed payment was already used on the chain. If the money moved, this order shows as paid in a moment. If not, it expires and you can place a new one."
    : used ? "A signed payment for this order was already used on the chain. If it was yours, this order shows as paid in a moment. If it was not, you can pay now."
    : sent === "failed" ? "The payment failed on chain and no money moved. You can sign again."
    : TEXT[v.status] || v.status);
  if (v.status === "expired") { sessionStorage.removeItem(key); order = null; show(); }
  const pay = unpaid && (!sent || sent === "failed" || used && !mine);
  el("buy").disabled = !pay && !!order;
  return {pay, done: !unpaid && v.status !== "paid"};
}

function shipTo() {
  const to = {};
  for (const input of el("shipping").querySelectorAll("input")) {
    if (!input.reportValidity()) return null;
    to[input.name] = input.value.trim();
  }
  return to;
}

async function connect() {
  const wallet = window.ethereum;
  if (!wallet) throw Error("Open this page in a browser with an Ethereum wallet.");
  const [from] = await wallet.request({method: "eth_requestAccounts"});
  account = from.toLowerCase();
  try {
    await wallet.request({method: "wallet_switchEthereumChain", params: [{chainId: CHAIN.chainId}]});
  } catch (e) {
    if (e.code !== 4902) throw e; // 4902: the wallet does not know this chain yet
    await wallet.request({method: "wallet_addEthereumChain", params: [CHAIN]});
  }
  return {wallet, from};
}

async function sign(wallet, from, terms, hint) {
  const until = Math.min(Math.floor(Date.parse(hint.expires_at) / 1000), Math.floor(Date.now() / 1000) + terms.maxTimeoutSeconds);
  const authorization = {from, to: terms.payTo, value: terms.amount, validAfter: "0", validBefore: String(until), nonce: hint.nonce};
  const fields = list => list.map(([name, type]) => ({name, type}));
  const typed = {
    types: {
      EIP712Domain: fields([["name", "string"], ["version", "string"], ["chainId", "uint256"], ["verifyingContract", "address"]]),
      TransferWithAuthorization: fields([["from", "address"], ["to", "address"], ["value", "uint256"],
        ["validAfter", "uint256"], ["validBefore", "uint256"], ["nonce", "bytes32"]]),
    },
    domain: {...terms.extra, chainId: 84532, verifyingContract: terms.asset},
    primaryType: "TransferWithAuthorization", message: authorization,
  };
  const signature = await wallet.request({method: "eth_signTypedData_v4", params: [from, JSON.stringify(typed)]});
  return {signature, authorization};
}

async function buy() {
  const to = order ? null : shipTo();
  if (!order && !to) return;
  const {wallet, from} = await connect();
  if (!order) {
    status("Checking the price with our printer.");
    order = await answer(await fetch("/shop/orders", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({product_id: product, ship_to: to})}));
    sessionStorage.setItem(key, JSON.stringify({order_id: order.order_id}));
    show();
  }
  if (!(await check()).pay) return;
  const path = "/shop/orders/" + order.order_id + "/payment";
  const asked = await fetch(path, {method: "POST"});
  if (asked.status !== 402) { await answer(asked); return; }
  const offer = JSON.parse(atob(asked.headers.get("PAYMENT-REQUIRED"))), terms = offer.accepts[0];
  status("Sign the payment in your wallet.");
  const payload = await sign(wallet, from, terms, await asked.json());
  await answer(await fetch(path, {method: "POST", headers: {"PAYMENT-SIGNATURE":
    btoa(JSON.stringify({x402Version: 2, resource: offer.resource, accepted: terms, payload}))}}));
  for (let i = 0; i < 40; i++) {
    const now = await check();
    if (now.done || now.pay) return;
    await new Promise(next => setTimeout(next, 3000));
  }
}

el("buy").onclick = async () => {
  el("buy").disabled = true;
  try {
    await buy();
    if (!order) el("buy").disabled = false;
  } catch (e) {
    status(e.message);
    el("buy").disabled = false;
  }
};
el("check").onclick = () => check().catch(e => status(e.message));

(async () => {
  const catalog = await answer(await fetch("/shop/products"));
  const p = catalog.products.find(p => p.id === product && p.kind === "print");
  if (p) {
    el("title").textContent = p.title;
    el("terms").textContent = p.price + " on Base Sepolia, shipping included.";
    el("notice").textContent = p.notice;
    if (p.mockup) { el("mockup").src = p.mockup; el("mockup").hidden = false; }
  }
  show();
  if (order) { await check(); return; }
  if (!p || !p.listed || p.available < 1) {
    el("shipping").hidden = true;
    throw Error("This product is not for sale now.");
  }
  el("buy").disabled = false;
})().catch(e => status(e.message));
