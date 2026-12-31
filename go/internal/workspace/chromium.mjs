// One private, offline Chromium instance per document. The Go parent is the
// only HTTP client. Never continue a paused request, including navigation.
import {spawn} from "node:child_process";
import {readFileSync} from "node:fs";

const opt = JSON.parse(readFileSync(0, "utf8"));
const proc = spawn(opt.chrome, [
  "--headless", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
  "--user-data-dir=" + opt.profile, "--disable-extensions", "--disable-background-networking",
  "--disable-sync", "--disable-component-update", "--disable-default-apps",
  "--disable-breakpad", "--disable-crash-reporter", "--disable-gpu", "--disable-quic",
  "--disable-features=AutofillServerCommunication,PreconnectToSearch,MediaRouter",
  "--no-pings", "--host-resolver-rules=MAP * ~NOTFOUND",
  "--proxy-server=http://127.0.0.1:1", "--proxy-bypass-list=<-loopback>", "about:blank"
], {stdio:["ignore","ignore","ignore","pipe","pipe"]});
let done = false;
function fail() {
  if (!done) {
    done = true;
    proc.kill("SIGKILL");
    process.exitCode = 1;
  }
}
process.on("unhandledRejection", fail);
process.on("uncaughtException", fail);
proc.on("error", fail);
proc.on("exit", () => { if (!done) process.exit(1); });
const timeout = setTimeout(fail, 14000);
timeout.unref();

let serial = 0;
const pending = new Map();
function send(method, params = {}, sessionId) {
  return new Promise((resolve,reject) => {
    const id = ++serial;
    pending.set(id, {resolve,reject});
    proc.stdio[3].write(JSON.stringify({id,method,params,sessionId}) + "\0");
  });
}
let opened = false;
let awaiting = false;
let loaded;
let navigation;
const ready = new Promise(resolve => loaded = resolve);
const clicked = new Promise(resolve => navigation = resolve);
let session;
const page = (method,params) => send(method,params,session);
async function dispatch(msg) {
  if (msg.id) {
    const waiter = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) waiter.reject(new Error("protocol error"));
    else waiter.resolve(msg.result);
    return;
  }
  if (msg.sessionId !== session) return;
  if (msg.method === "Page.loadEventFired" && opened) loaded();
  if (msg.method !== "Fetch.requestPaused") return;
  const {request,resourceType,requestId} = msg.params;
  if (!opened && resourceType === "Document" && request.url === opt.url && request.method === "GET") {
    opened = true;
    const responseHeaders = [
      {name:"Content-Type",value:"text/html; charset=utf-8"},
      {name:"Cache-Control",value:"no-store"},
      {name:"Content-Security-Policy",value:"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'; frame-src 'none'"},
      {name:"Referrer-Policy",value:"no-referrer"}
    ];
    await page("Fetch.fulfillRequest",{requestId,responseCode:200,responseHeaders,body:opt.document});
    return;
  }
  if (resourceType === "Document" && awaiting) {
    awaiting=false;
    navigation({method:request.method,url:request.url,body:request.postData ?? "",
        type:Object.entries(request.headers).find(([k])=>k.toLowerCase()==="content-type")?.[1] ?? ""});
  }
  await page("Fetch.failRequest",{requestId,errorReason:"BlockedByClient"});
}
let input = "";
proc.stdio[4].setEncoding("utf8");
proc.stdio[4].on("data",data=>{
  input+=data;
  let end;
  while((end=input.indexOf("\0"))>=0){
    const line=input.slice(0,end);
    input=input.slice(end+1);
    if(line) dispatch(JSON.parse(line));
  }
});

function inspect(kind, id, extra) {
  if (kind === "read") {
    return {title:document.title.slice(0,200),text:document.body.innerText.slice(0,32000)};
  }
  // The caller supplies IDs, never selectors, expressions or scripts.
  if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(id)) throw Error();
  const els = document.querySelectorAll("#"+id);
  if (els.length !== 1) throw Error();
  const el=els[0];
  el.scrollIntoView({block:"center",inline:"center"});
  const r = el.getBoundingClientRect();
  const x=r.left+r.width/2, y=r.top+r.height/2;
  if (r.width<=0 || r.height<=0 || !el.contains(document.elementFromPoint(x,y)) ||
      !el.checkVisibility({opacityProperty:true,visibilityProperty:true}) || el.matches(":disabled")) throw Error();
  if(kind==="text") return el.innerText;
  if(kind==="link") {
    if(!(el instanceof HTMLAnchorElement) || el.target || el.hasAttribute("download") || el.hasAttribute("ping")) throw Error();
  } else if(kind==="submit") {
    if(!(el instanceof HTMLButtonElement) || el.type!=="submit" || el.name || !el.form ||
      el.form.method!=="post" || el.form.target || el.form.enctype!=="application/x-www-form-urlencoded" ||
      ["formmethod","formaction","formenctype","formtarget"].some(n=>el.hasAttribute(n))) throw Error();
    const names=[...el.form.elements].filter(e=>e.name).map(e=>e.name).sort();
    if(JSON.stringify(names)!==JSON.stringify(extra.sort())) throw Error();
  } else {
    const submit=document.getElementById(extra);
    if(!(el instanceof HTMLInputElement) || !el.form || el.form !== submit.form ||
      el.readOnly || el.name!==id || el.value!=="" && kind!=="check") throw Error();
    if (kind==="check") {
      if(el.type!=="checkbox" || el.checked || el.value!=="yes") throw Error();
    } else {
      if(!["text","email","password","tel","search"].includes(el.type)) throw Error();
      el.focus();
      if(document.activeElement!==el) throw Error();
    }
  }
  return {x,y};
}

async function main(){
  const context=await send("Target.createBrowserContext",{disposeOnDetach:true});
  const tab=await send("Target.createTarget",{url:"about:blank",browserContextId:context.browserContextId});
  ({sessionId:session}=await send("Target.attachToTarget",{targetId:tab.targetId,flatten:true}));
  await page("Page.enable");
  await page("Network.enable",{maxPostDataSize:131072});
  await page("Network.setBypassServiceWorker",{bypass:true});
  await page("Emulation.setDeviceMetricsOverride",{width:1200,height:800,deviceScaleFactor:1,mobile:false});
  await page("Fetch.enable",{patterns:[{urlPattern:"*"}]});
  await page("Page.navigate",{url:opt.url});
  await ready;
  const top=(await page("Page.getFrameTree")).frameTree.frame;
  if (top.url!==opt.url) throw Error();
  const world=await page("Page.createIsolatedWorld",{frameId:top.id,worldName:"office-inspection"});
  const inspectPage=async(...args)=>{
    const response=await page("Runtime.callFunctionOn",{
      executionContextId:world.executionContextId,functionDeclaration:inspect.toString(),
      arguments:args.map(value=>({value})),returnByValue:true
    });
    if(response.exceptionDetails) throw Error();
    return response.result.value;
  };
  const click=async at=>{
    for(const type of ["mousePressed","mouseReleased"]){
      await page("Input.dispatchMouseEvent",{type,button:"left",clickCount:1,x:at.x,y:at.y});
    }
  };
  let out={};
  if(opt.operation==="public"){
    out=await inspectPage("read");
    if(opt.screenshot) out.png=(await page("Page.captureScreenshot",{format:"png"})).data;
  } else if(opt.operation==="review") {
    if (opt.identity) out.identity=await inspectPage("text",opt.identity);
    if (opt.terms) out.terms=await inspectPage("text",opt.terms);
    if (opt.checkout) out.checkout=await inspectPage("text",opt.checkout);
  } else if(opt.operation==="link"){
    const at=await inspectPage("link",opt.button);
    awaiting=true;
    await click(at);
    out.submission=await clicked;
  } else {
    const names=Object.keys(opt.fields);
    await inspectPage("submit",opt.button,names);
    for(const [field,value] of Object.entries(opt.fields)){
      if(field===opt.checkbox) await click(await inspectPage("check",field,opt.button));
      else {
        await inspectPage("type",field,opt.button);
        await page("Input.insertText",{text:value});
      }
    }
    if(opt.identity) out.identity=await inspectPage("text",opt.identity);
    if(opt.terms) out.terms=await inspectPage("text",opt.terms);
    if(opt.checkout) out.checkout=await inspectPage("text",opt.checkout);
    const at=await inspectPage("submit",opt.button,names);
    awaiting=true;
    await click(at);
    out.submission=await clicked;
  }
  await send("Target.disposeBrowserContext",{browserContextId:context.browserContextId});
  done=true;
  proc.kill("SIGKILL");
  process.stdout.write(JSON.stringify(out));
}
main().catch(fail);
