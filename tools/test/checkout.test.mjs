// The checkout page's script, run against a pretend office, page and wallet. node --test tools/test/
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const script = readFileSync(new URL('../../cmd/director-office/checkout.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../../cmd/director-office/checkout.html', import.meta.url), 'utf8');
const asset = '0x' + '1'.repeat(40), payTo = '0x' + '2'.repeat(40), from = '0x' + '3'.repeat(40);
const terms = {scheme: 'exact', network: 'eip155:84532', asset, amount: '25000000', payTo, maxTimeoutSeconds: 300,
  extra: {name: 'USDC', version: '2'}};
const buyer = {name: 'Test Buyer', email: 'buyer@example.invalid', address1: '1 Test St', address2: '', city: 'Testville', state: 'DE', zip: '19801'};

// page loads the script. opts: listed, saved (an order from before), states (what the order says,
// one per read, the last repeated), expiresIn (seconds), wallet (a function that may throw by method).
async function page(opts = {}) {
  const fields = Object.entries(buyer).map(([name, value]) => ({name, value, reportValidity: () => opts.valid !== false}));
  const nodes = {}, session = new Map(), signed = [], sent = [], calls = [], chains = [];
  for (const [, id, rest] of html.matchAll(/id="(\w+)"([^>]*)/g)) {
    nodes[id] = {textContent: '', hidden: / hidden/.test(rest), disabled: / disabled/.test(rest)};
  }
  nodes.shipping.querySelectorAll = () => fields;
  if (opts.saved) session.set('coeternal-order:print-5-42', JSON.stringify({order_id: opts.saved}));
  const states = [...(opts.states || [{status: 'awaiting payment'}, {status: 'paid'}, {status: 'on hold'}])];
  const ctx = vm.createContext({URL, JSON, Date, Promise, Error, Math, atob, btoa, setTimeout: f => queueMicrotask(f),
    location: {href: 'https://office.example/shop/checkout?product=print-5-42'},
    document: {getElementById: id => { assert.ok(nodes[id], 'no element ' + id); return nodes[id]; }},
    sessionStorage: {setItem: (k, v) => session.set(k, v), getItem: k => session.get(k) ?? null, removeItem: k => session.delete(k)},
    window: {ethereum: {request: async ({method, params}) => {
      opts.wallet?.(method);
      if (method === 'eth_requestAccounts') return [from];
      if (method.startsWith('wallet_')) { chains.push([method, params[0].chainId]); return null; }
      assert.equal(method, 'eth_signTypedData_v4');
      assert.equal(params[0], from);
      signed.push(JSON.parse(params[1]));
      return '0xsignature';
    }}},
    fetch: async (path, o = {}) => {
      calls.push((o.method || 'GET') + ' ' + path);
      if (path === '/shop/products') return Response.json({products: [{id: 'print-5-42', kind: 'print', title: 'Tee (M)',
        price: '25.00 USDC', listed: opts.listed !== false, available: 3, notice: 'Test store.'}]});
      if (path === '/shop/orders') {
        sent.push(JSON.parse(o.body));
        return opts.refuse ? Response.json({detail: opts.refuse}, {status: 422}) : Response.json({order_id: 'abc'}, {status: 201});
      }
      if (path === '/shop/orders/abc') return Response.json(states.length > 1 ? states.shift() : states[0]);
      assert.equal(path, '/shop/orders/abc/payment');
      if (!o.headers) {
        if (opts.closed) return Response.json({detail: 'this order is closed to payments'}, {status: 410});
        return Response.json({expires_at: new Date(Date.now() + (opts.expiresIn || 3600) * 1000).toISOString(), nonce: '0x' + '4'.repeat(64)},
          {status: 402, headers: {'PAYMENT-REQUIRED': btoa(JSON.stringify({x402Version: 2, resource: {url: path}, accepts: [terms]}))}});
      }
      sent.push(JSON.parse(atob(o.headers['PAYMENT-SIGNATURE'])));
      return Response.json({status: 'payment submitted'}, {status: 202});
    }});
  vm.runInContext(script, ctx);
  await new Promise(setImmediate);
  return {nodes, session, signed, sent, calls, chains, status: () => nodes.status.textContent};
}

test('a buyer orders, signs once, and sees the order on hold', async () => {
  const p = await page();
  assert.equal(p.nodes.buy.disabled, false);
  await p.nodes.buy.onclick();
  assert.deepEqual(p.sent[0], {product_id: 'print-5-42', ship_to: buyer});
  assert.equal(p.signed.length, 1);
  const {domain, message} = p.signed[0];
  assert.deepEqual(domain, {name: 'USDC', version: '2', chainId: 84532, verifyingContract: asset});
  assert.equal(message.to, payTo);
  assert.equal(message.value, '25000000');
  assert.deepEqual(p.sent[1].accepted, terms);
  assert.deepEqual(p.sent[1].payload, {signature: '0xsignature', authorization: message});
  assert.match(p.status(), /on hold/);
  assert.match(p.nodes.order.textContent, /abc/);
  assert.equal(p.nodes.buy.disabled, true);
  assert.ok(![...p.session.values()].join().includes('Test St'), 'the address must not be kept in the browser');
});

test('a returning buyer sees the order and is not asked to pay twice', async () => {
  const p = await page({saved: 'abc', states: [{status: 'awaiting payment', payment: {state: 'submitted'}}]});
  assert.match(p.status(), /Waiting for the chain/);
  assert.equal(p.nodes.buy.disabled, true);
  assert.equal(p.nodes.shipping.hidden, true);
});

test('a failed payment can be signed again for the same order', async () => {
  const p = await page({saved: 'abc', states: [{status: 'awaiting payment', payment: {state: 'failed'}},
    {status: 'awaiting payment', payment: {state: 'failed'}}, {status: 'paid'}, {status: 'needs a person'}]});
  assert.equal(p.nodes.buy.disabled, false);
  await p.nodes.buy.onclick();
  assert.equal(p.signed.length, 1);
  assert.ok(!p.calls.includes('POST /shop/orders'));
  assert.match(p.status(), /needing a person/);
});

test('a payment that was handed in by someone else is not called lost, nor signed again', async () => {
  const used = {status: 'awaiting payment', payment: {state: 'already used', payer: '0x' + '3'.repeat(40)}};
  const p = await page({saved: 'abc', states: [used]});
  assert.match(p.status(), /already used/);
  assert.doesNotMatch(p.status(), /no money moved/);
  await p.nodes.buy.onclick();
  assert.equal(p.signed.length, 0);
  assert.match(p.status(), /Your signed payment was already used/);
  assert.equal(p.nodes.buy.disabled, true);
});

test("a stranger's used-up payment does not stop the buyer", async () => {
  const used = {status: 'awaiting payment', payment: {state: 'already used', payer: '0x' + 'Ab'.repeat(20)}};
  const p = await page({saved: 'abc', states: [used, used, {status: 'paid'}, {status: 'on hold'}]});
  assert.doesNotMatch(p.status(), /Your signed payment/);
  assert.equal(p.nodes.buy.disabled, false);
  await p.nodes.buy.onclick();
  assert.equal(p.signed.length, 1);
  assert.match(p.status(), /on hold/);
});

test('an expired order makes room for a new one', async () => {
  const p = await page({saved: 'abc', states: [{status: 'expired'}]});
  assert.equal(p.session.size, 0);
  assert.equal(p.nodes.buy.disabled, false);
  assert.equal(p.nodes.shipping.hidden, false);
});

test('nothing is signed when the order is refused, closed, unlisted or incomplete', async () => {
  for (const [opts, text] of [[{refuse: 'sold out'}, /sold out/], [{closed: true}, /closed/], [{valid: false}, /^$/]]) {
    const p = await page(opts);
    await p.nodes.buy.onclick();
    assert.equal(p.signed.length, 0);
    assert.match(p.status(), text);
    assert.equal(p.nodes.buy.disabled, false);
  }
  const p = await page({listed: false});
  assert.equal(p.nodes.buy.disabled, true);
  assert.match(p.status(), /not for sale/);
});

test('a wallet that declines leaves the order open, and one without the chain is given it', async () => {
  let p = await page({wallet: m => { if (m === 'eth_signTypedData_v4') throw Error('declined'); }});
  await p.nodes.buy.onclick();
  assert.match(p.status(), /declined/);
  assert.equal(p.sent.length, 1);
  assert.equal(p.nodes.buy.disabled, false);
  p = await page({wallet: m => { if (m === 'wallet_switchEthereumChain') throw Object.assign(Error('unknown chain'), {code: 4902}); }});
  await p.nodes.buy.onclick();
  assert.deepEqual(p.chains, [['wallet_addEthereumChain', '0x14a34']]);
  assert.equal(p.signed.length, 1);
});

for (const [name, expiresIn, want] of [['the payment window', 3600, 300], ['the order deadline', 120, 120]]) {
  test('the signature ends with ' + name, async () => {
    const start = Math.floor(Date.now() / 1000);
    const p = await page({expiresIn});
    await p.nodes.buy.onclick();
    const left = Number(p.signed[0].message.validBefore) - start;
    assert.ok(left >= want - 1 && left <= want + 2, String(left));
  });
}
