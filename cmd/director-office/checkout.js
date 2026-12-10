"use strict";
const el=id=>document.getElementById(id);
const product=new URL(location.href).searchParams.get("product");
const key="coeternal-order:"+product;
let printed=false;
let order=JSON.parse(sessionStorage.getItem(key)||"null");
const status=t=>el("status").textContent=t;
async function json(url,options){const r=await fetch(url,options);if(!r.ok)throw Error(await r.text());return r.json()}
async function check(){
 const v=await json("/shop/orders/"+order.order_id);
 status(v.status);
 if(v.status==="on-hold"){el("certificate").textContent="Printify order "+v.printify_order_id+" is on hold.";el("buy").disabled=true}
 if(v.certificate){el("certificate").textContent=JSON.stringify({certificate:v.certificate,entry_sha256:v.certificate_entry_sha256},null,2);el("buy").disabled=true}
 if(v.status==="expired"){sessionStorage.removeItem(key);order=null;el("check").hidden=true;el("buy").disabled=false}
 return v.status
}
async function buy(){
 let recipient;
 if(printed&&!order&&!el("recipient").hidden){
  recipient={};
  for(const input of el("recipient").querySelectorAll("input")){
   if(!input.reportValidity())return;
   recipient[input.name]=input.value.trim();
  }
  recipient.country=recipient.country.toUpperCase();
  if(recipient.country==="US")recipient.region=recipient.region.toUpperCase();
 }
 const wallet=window.ethereum;if(!wallet)throw Error("Open checkout in a browser with an Ethereum wallet.");
 const [from]=await wallet.request({method:"eth_requestAccounts"});
 await wallet.request({method:"wallet_switchEthereumChain",params:[{chainId:"0x14a34"}]});
 if(!order){order=await json("/shop/orders",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({product_id:product,recipient,inscription:el("inscription").value})});sessionStorage.setItem(key,JSON.stringify(order))}
 el("check").hidden=false;
 if(await check()!=="awaiting payment")return;
 const path="/checkout/orders/"+order.order_id+"/payment",headers={"X-Order-Token":order.status_token};
 const challenge=await fetch(path,{method:"POST",headers});if(challenge.status!==402)throw Error(await challenge.text());
 const offer=JSON.parse(atob(challenge.headers.get("PAYMENT-REQUIRED"))),terms=offer.accepts[0],hint=await challenge.json();
 const deadline=Math.min(Math.floor(Date.parse(hint.expires_at)/1000),Math.floor(Date.now()/1000)+terms.maxTimeoutSeconds);
 const authorization={from,to:terms.payTo,value:terms.amount,validAfter:"0",validBefore:String(deadline),nonce:hint.nonce};
 const fields=(pairs)=>pairs.map(([name,type])=>({name,type}));
 const typed={types:{EIP712Domain:fields([["name","string"],["version","string"],["chainId","uint256"],["verifyingContract","address"]]),TransferWithAuthorization:fields([["from","address"],["to","address"],["value","uint256"],["validAfter","uint256"],["validBefore","uint256"],["nonce","bytes32"]])},domain:{...terms.extra,chainId:84532,verifyingContract:terms.asset},primaryType:"TransferWithAuthorization",message:authorization};
 const signature=await wallet.request({method:"eth_signTypedData_v4",params:[from,JSON.stringify(typed)]});
 headers["PAYMENT-SIGNATURE"]=btoa(JSON.stringify({x402Version:2,resource:offer.resource,accepted:terms,payload:{signature,authorization}}));
 await json(path,{method:"POST",headers});
 status(printed?"Payment submitted. Waiting for Printify to confirm the hold.":"Payment submitted. Waiting for the signed certificate.");
 for(let i=0;i<20;i++){await new Promise(r=>setTimeout(r,3000));const state=await check();if(["issued","on-hold","expired"].includes(state))return}
}
el("buy").onclick=async()=>{el("buy").disabled=true;try{await buy()}catch(e){status(e.message)}finally{if(!el("certificate").textContent)el("buy").disabled=false}};
el("check").onclick=()=>check().catch(e=>status(e.message));
(async()=>{const catalog=await json("/shop/products"),p=catalog.products.find(p=>p.id===product&&p.listed);if(!p)throw Error("This product is unavailable.");printed=p.kind==="printify";el("inscriptionLabel").hidden=printed;el("recipient").hidden=!p.recipient_required||!!order;el("title").textContent=p.title;el("terms").textContent=p.price+" on Base Sepolia. "+(p.notice||catalog.notice);el("buy").disabled=p.available<1&&!order;if(p.checkout_message)status(p.checkout_message);if(order){el("check").hidden=false;await check()}})().catch(e=>status(e.message));
