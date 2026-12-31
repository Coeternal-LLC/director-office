import test from "node:test";
import assert from "node:assert/strict";
import {serve} from "./worker.mjs";

test("separate release, per-site hold, global freeze, generation and static staging",async()=>{
 const env={CONTROL:"control.example.test",RELEASE:"R".repeat(40),DIRECTOR:"D".repeat(40),SITES:JSON.stringify({"stage.example.test":"staging","shop.example.test":"public"})};
 const state=new Map();
 const db={get:async k=>Array.isArray(k)?new Map(k.map(key=>[key,state.get(key)])):state.get(k),
 put:async(k,v)=>state.set(k,v), delete:async k=>(Array.isArray(k)?k:[k]).forEach(key=>state.delete(key)),
 transaction:async fn=>fn(db)};
 const host="stage.example.test";
 const get=(path="",name=host)=>serve(new Request("https://"+name+"/"+path),env,db);
 const post=(operation,revision,extra={},token=env.DIRECTOR,expires=4e9)=>serve(new Request("https://"+env.CONTROL+"/revision",{
 method:"POST",headers:{Authorization:"Bearer "+token},body:JSON.stringify({id:"f".repeat(64),expires,operation,args:{revision,...extra}})}),env,db);
 const bundle={host,files:{"/index.html":btoa("hello"),"/block.txt":btoa("private")},blocked:["/block.txt"],redirects:{"/old.html":"/index.html"}};
 assert.equal((await get()).status,404);
 assert.equal((await post("publish",0,bundle)).status,400);
 assert.equal((await post("publish",0,bundle,env.RELEASE,1)).status,409);
 assert.equal((await post("publish",0,{...bundle,redirects:{"/old.html":"//wrong.test"}},env.RELEASE)).status,400);
 assert.equal((await post("publish",0,bundle,env.RELEASE)).status,200);
 assert.equal((await post("remove",0,{host},env.RELEASE)).status,409);
 const page=await get();
 assert.equal(await page.text(),"hello");
 assert.match(page.headers.get("X-Robots-Tag"),/noindex/);
 assert.equal((await get("old.html")).headers.get("Location"),"/index.html");
 assert.equal((await get("block.txt")).status,403);
 assert.equal((await get("","other.example.test")).status,404);
 assert.equal((await post("pause",1,{host})).status,200);
 assert.equal((await get()).status,503);
 assert.equal((await post("publish",2,bundle,env.RELEASE)).status,409);
 assert.equal((await post("freeze",2)).status,200);
 assert.equal((await post("restore",3,{host})).status,200);
 assert.equal((await get()).status,503);
 assert.equal((await post("thaw",4,{},env.RELEASE)).status,400);
 assert.equal((await post("thaw",4)).status,200);
 assert.equal((await get()).status,200);
 assert.equal((await post("remove",5,{host},env.RELEASE)).status,200);
 assert.equal((await get()).status,404);
});

test("holds win a race with release, repeat safely and cannot replay through resumption",async()=>{
 const host="stage.example.test", env={CONTROL:"control.example.test",RELEASE:"R".repeat(40),DIRECTOR:"D".repeat(40),SITES:JSON.stringify({[host]:"staging"})};
 for(const [hold,resume] of [["freeze","thaw"],["pause","restore"]])for(const releasesFirst of [false,true]){
   const state=new Map(),db={get:async k=>state.get(k),put:async(k,v)=>state.set(k,v),transaction:async fn=>fn(db)};
   const post=(op,revision,data="YQ==")=>serve(new Request("https://control.example.test/revision",{
     method:"POST",headers:{Authorization:"Bearer "+(op==="publish"?env.RELEASE:env.DIRECTOR)},
     body:JSON.stringify({operation:op,id:"f".repeat(64),expires:4e9,args:{revision,host:["freeze","thaw"].includes(op)?undefined:host,
       files:op==="publish"?{"/index.html":data}:undefined}})}),env,db);
   if(releasesFirst)assert.equal((await post("publish",0)).status,200);
   const rev=releasesFirst?2:1;
   assert.equal((await (await post(hold,0)).json()).revision,rev);
   assert.equal((await (await post(hold,0)).json()).already_held,true);
   assert.equal((await post("publish",rev)).status,409);
   assert.equal((await post(resume,0)).status,409);
   assert.equal((await post(resume,rev)).status,200);
   assert.equal((await post(hold,0)).status,409);
   assert.equal((await post("publish",rev+1,"x".repeat(1200001))).status,413);
 }
});
