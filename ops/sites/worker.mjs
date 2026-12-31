// One strongly consistent inventory. A transaction changes both the release
// and its generation. Only the independent Director credential can undo a hold.
const types = { html:"text/html; charset=utf-8", txt:"text/plain; charset=utf-8", css:"text/css", png:"image/png", jpg:"image/jpeg", webp:"image/webp", woff2:"font/woff2" };
const validPath = s => typeof s === "string" && /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\.(html|txt|css|png|jpg|webp|woff2)$/.test(s) && s.length<=160;
const empty = status => new Response(null,{ status,headers:{"Cache-Control":"no-store"} });
const control = new Set(["freeze","thaw","pause","restore"]);
const releases = new Set(["publish","remove"]);
const all = new Set(["freeze","thaw"]);
const utf8 = new TextEncoder();
function authorized(token, header) {
  if (typeof token!=="string" || token.length<32 || !header) return false;
  const a=utf8.encode("Bearer "+token), b=utf8.encode(header);
  if(a.length!==b.length)return false;
  let diff=0;
  for(let i=0;i<a.length;i++)diff|=a[i]^b[i];
  return diff===0;
}

function bundle(args){
  const files=Object.entries(args.files??{});
  if(files.length>96||!Object.hasOwn(args.files??{},"/index.html"))return false;
  let total=0;
  for(const [path,data] of files){
    if(!validPath(path)||typeof data!=="string"||!data.length||data.length>81920||btoa(atob(data))!==data)return false;
    total+=data.length;
  }
  const blocked=args.blocked??[], redirects=Object.entries(args.redirects??{});
  return total<=1048576 && blocked.length<=64 && blocked.every(validPath) &&
    redirects.length<=64 && redirects.every(([path,to])=>validPath(path)&&validPath(to)&&
      Object.hasOwn(args.files,to)&&!Object.hasOwn(args.redirects,to));
}

async function update(request, env, storage, inventory){
  if(request.method!=="POST" || new URL(request.url).pathname!=="/revision")return empty(405);
  const h=request.headers.get("authorization");
  const director=authorized(env.DIRECTOR,h), release=authorized(env.RELEASE,h);
  if(director===release)return empty(403);
  if(Number(request.headers.get("content-length"))>1200000)return empty(413);
  const reader=request.body.getReader(), chunks=[];
  let size=0;
  for(;;){
    const {value,done}=await reader.read();
    if(done)break;
    if((size+=value.byteLength)>1200000){await reader.cancel();return empty(413)}
    chunks.push(value);
  }
  const {id,operation:op,expires,args:a}=JSON.parse(await new Blob(chunks).text());
  if(!/^[0-9a-f]{64}$/.test(id)||!Number.isSafeInteger(expires)||!Number.isSafeInteger(a.revision)||a.revision<0||
    !(director?control:releases).has(op)|| (all.has(op)?a.host!==undefined:!Object.hasOwn(inventory,a.host))||
    (op==="publish"&&!bundle(a)))return empty(400);
  const receipt=await storage.transaction(async tx=>{
    const rev=(await tx.get("revision"))??0;
    const hold=op==="freeze"||op==="pause", resumed="resumed:"+(a.host??"*");
    if(expires*1000<=Date.now()||!Number.isSafeInteger(rev+1)||a.revision>rev)return null;
    // An intervening release must not block a hold. A deliberate resumption
    // invalidates earlier holds for this target, even after content removal.
    if(hold){
      if(a.revision<((await tx.get(resumed))??0))return null;
      if(all.has(op)?await tx.get("frozen"):(await tx.get("site:"+a.host))?.paused)
        return {id,revision:rev,operation:op,already_held:true};
    }else if(a.revision!==rev)return null;
    if(op==="thaw"||op==="restore")await tx.put(resumed,rev+1);
    if(all.has(op))await tx.put("frozen",op==="freeze");
    else {
      const site="site:"+a.host;
      const old=await tx.get(site)??{};
      if(director)await tx.put(site,{...old,paused:op==="pause"});
      else {
        if(old.paused||await tx.get("frozen"))return null;
        if(old.paths?.length)await tx.delete(old.paths.map(p=>site+p));
        if(op==="remove")await tx.delete(site);
        else {
          for(const [path,data] of Object.entries(a.files))await tx.put(site+path,data);
          await tx.put(site,{paths:Object.keys(a.files),blocked:a.blocked??[],redirects:a.redirects??{}});
        }
      }
    }
    const result={id,revision:rev+1,operation:op};
    await tx.put("revision",rev+1);
    await tx.put("last",result);
    return result;
  });
  return receipt?Response.json(receipt):empty(409);
}

export async function serve(request,env,storage){
  try{
    const url=new URL(request.url), inventory=JSON.parse(env.SITES);
    if(url.protocol!=="https:"||url.port||Object.hasOwn(inventory,env.CONTROL))return empty(421);
    if(url.hostname===env.CONTROL){
      if(url.search)return empty(400);
      if(request.method==="GET"&&url.pathname==="/status"&&authorized(env.DIRECTOR,request.headers.get("authorization")))
        return Response.json((await storage.get("last"))??{revision:0},{headers:{"Cache-Control":"no-store"}});
      return await update(request,env,storage,inventory);
    }
    if(!Object.hasOwn(inventory,url.hostname)||!["GET","HEAD"].includes(request.method))return empty(404);
    const site="site:"+url.hostname, path=url.pathname==="/"?"/index.html":url.pathname;
    if(!validPath(path))return empty(404);
    const seen=await storage.get(["frozen",site,site+path]), state=seen.get(site);
    if(seen.get("frozen")||state?.paused)return empty(503);
    if(!state?.paths)return empty(404);
    if(state.blocked.includes(path))return empty(403);
    const headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",
      "Content-Security-Policy":"default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"};
    if(inventory[url.hostname]==="staging")headers["X-Robots-Tag"]="noindex, nofollow";
    if(Object.hasOwn(state.redirects,path))return new Response(null,{status:302,headers:{...headers,Location:state.redirects[path]}});
    const data=seen.get(site+path);
    if(!data)return empty(404);
    return new Response(request.method==="HEAD"?null:Uint8Array.from(atob(data),c=>c.charCodeAt(0)),{
      headers:{...headers,"Content-Type":types[path.split(".").at(-1)]}
    });
  }catch{return empty(400)}
}
