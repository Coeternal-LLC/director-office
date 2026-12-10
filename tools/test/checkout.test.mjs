import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const script = readFileSync(new URL('../../cmd/director-office/checkout.js', import.meta.url),'utf8');
const id = 'demo', asset = '0x'+'1'.repeat(40), to='0x'+'2'.repeat(40), from='0x'+'3'.repeat(40);
const terms={scheme:'exact',network:'eip155:84532',asset,amount:'1000000',payTo:to,maxTimeoutSeconds:300,extra:{name:'USDC',version:'2'}};
async function fixture(mode){
 const printed=mode==="printify";
 const fields=Object.entries({first_name:"Test",last_name:"Buyer",email:"buyer@example.invalid",city:"Test City",country:"us",region:"ca"}).map(([name,value])=>({name,value,reportValidity:()=>true}));
 const nodes={recipient:{querySelectorAll:()=>fields}},session=new Map(),requests=[],signed=[]; let settled=false;
 const ctx=vm.createContext({URL,JSON,Date,Promise,Error,atob,btoa,location:{href:'https://office.example/checkout?product=demo'},setTimeout:f=>queueMicrotask(f),
 document:{getElementById:k=>(nodes[k]??={value:'example inscription',textContent:''})},
 sessionStorage:{setItem:(k,v)=>session.set(k,v),getItem:k=>session.get(k),removeItem:k=>session.delete(k)},
 window:{ethereum:{request:async({method,params})=>{
 if(method==='eth_requestAccounts')return [from];if(method==='wallet_switchEthereumChain'){assert.equal(params[0].chainId,'0x14a34');return}
 assert.equal(method,'eth_signTypedData_v4');signed.push(JSON.parse(params[1]));if(mode==='reject')throw Error('wallet declined');return 'example-signature'}}},
 fetch:async(path,opts={})=>{requests.push([path,opts]);
 if(path==='/shop/products')return Response.json({products:[{id,listed:true,available:1,title:printed?'Staging mug':'Certificate',kind:printed?'printify':'certificate',recipient_required:printed,price:'1 USDC'}],notice:'Test only'});
 if(path==='/shop/orders'){
  if(printed){const body=JSON.parse(opts.body);assert.equal(body.recipient.country,"US");assert.equal(body.recipient.email,"buyer@example.invalid")}
  return Response.json({order_id:'o',status_token:'private-token'});
 }
 if(path==='/shop/orders/o')return Response.json(settled?(printed?{status:'on-hold',printify_order_id:'vendor-o'}:{status:'issued',certificate:{serial:4},certificate_entry_sha256:'hash'}):{status:'awaiting payment'});
 assert.equal(path,'/checkout/orders/o/payment');assert.equal(opts.headers['X-Order-Token'],'private-token');
 if(!opts.headers['PAYMENT-SIGNATURE']){
 if(mode==='expired')return new Response('order is closed',{status:410});
 return Response.json({expires_at:new Date(Date.now()+(mode==="near-deadline"?120000:600000)).toISOString(),nonce:'0x'+'4'.repeat(64)},{status:402,headers:{'PAYMENT-REQUIRED':btoa(JSON.stringify({x402Version:2,resource:{url:path},accepts:[terms]}))}})}
 const payload=JSON.parse(atob(opts.headers['PAYMENT-SIGNATURE']));assert.deepEqual(payload.accepted,terms);assert.equal(payload.payload.authorization.to,to);
 settled=true;return Response.json({status:'waiting for certificate'},{status:202});}});
 vm.runInContext(script,ctx);await new Promise(setImmediate);await nodes.buy.onclick();return {nodes,signed,settled}
}
test('wallet signs the order and checkout retrieves its certificate',async()=>{const {nodes,signed,settled}=await fixture('success');assert.ok(settled);assert.equal(signed[0].domain.chainId,84532);assert.equal(signed[0].message.value,'1000000');assert.equal(signed[0].domain.verifyingContract,asset);assert.match(nodes.certificate.textContent,/"serial": 4/)});
for(const mode of ['reject','expired'])test(mode+' leaves payment unsettled',async()=>{const result=await fixture(mode);assert.equal(result.settled,false);assert.equal(result.signed.length,mode==='expired'?0:1);assert.match(result.nodes.status.textContent,/closed|declined/)});

test('wallet checkout submits a private recipient and displays the verified hold',async()=>{
 const {nodes,settled,signed}=await fixture('printify');
 assert.equal(settled,true);
 assert.equal(nodes.inscriptionLabel.hidden,true);
 assert.equal(signed[0].message.value,'1000000');
 assert.equal(nodes.certificate.textContent,'Printify order vendor-o is on hold.');
});

for(const [mode,seconds] of [["full-window",300],["near-deadline",120]]){
 test(mode+" bounds the wallet authorization",async()=>{
  const start=Math.floor(Date.now()/1000);
  const {signed}=await fixture(mode);
  const deadline=Number(signed[0].message.validBefore);
  assert.ok(deadline>=start+seconds && deadline<=Math.floor(Date.now()/1000)+seconds);
 });
}
