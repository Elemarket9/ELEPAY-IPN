// Test-only loopback host; never deploy this file or its fixtures.
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {readFile,mkdtemp,rm} from "node:fs/promises";
import {spawn} from "node:child_process";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {once} from "node:events";
import {randomUUID,createHash} from "node:crypto";
import {setTimeout as sleep} from "node:timers/promises";

const scope=randomUUID(),foreign=randomUUID(),receipt=randomUUID(),second=randomUUID(),missing=randomUUID();
const stamp=new Date().toISOString();
const root=new URL("../",import.meta.url);
const assets=new Map([["/","index.html"],["/portal.css","portal.css"],["/portal.js","portal.js"],["/portal-model.mjs","portal-model.mjs"]]);
const mime={html:"text/html",css:"text/css",js:"text/javascript",mjs:"text/javascript"};
let mode="normal",inquiryRequests=0,reviewRequests=0,holdReview=false,reviewArrived=null,releaseReview=null;
const counts={};
const server=createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,"http://127.0.0.1");
  const headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Security-Policy":"frame-ancestors 'none'"};
  const json=(body,status=200)=>{res.writeHead(status,{...headers,"Content-Type":"application/json"});res.end(JSON.stringify(body));};
  const data=(value,scopeValue=scope)=>json({schema:"ipn-portal-data-v1",scope:scopeValue,asOf:stamp,data:value});
  counts[url.pathname]=(counts[url.pathname]||0)+1;
  if(req.method==="GET"&&assets.has(url.pathname)){
   const file=assets.get(url.pathname);res.writeHead(200,{...headers,"Content-Type":mime[file.split(".").pop()]});res.end(await readFile(new URL(file,root)));return;
  }
  if(url.pathname==="/session"&&req.method==="GET"){
   if(mode==="denied"){json({},401);return;}
   const dedicated={
    "claim-submit":{view:"participant",endpoints:{participant:{}},inquiries:{claimResult:"/inquiry/claimResult"},actions:{claimSubmit:"/action/claim-submit"}},
    "claim-reader":{view:"participant",endpoints:{participant:{}},inquiries:{claimResult:"/inquiry/claimResult",claimStatus:"/inquiry/claimStatus",claimLocalDispatch:"/inquiry/claimLocalDispatch"}},
    "review-only":{view:"participant",endpoints:{participant:{risk:"/read/risk"}},actions:{review:"/bank-review"},inquiries:{review:"/inquiry/review"}},
    "batch-intake":{view:"platform",endpoints:{platform:{}},actions:{platformBatchSubmit:"/platform/batch/submit"}},
    "payout-intake":{view:"platform",endpoints:{platform:{}},actions:{platformPayoutSubmit:"/platform/payout/submit"}},
    "fx-intake":{view:"platform",endpoints:{platform:{}},actions:{platformFxRequest:"/platform/fx/request"}},
    "platform-only":{view:"platform",endpoints:{platform:{}},actions:{platformStatus:"/platform/status"}},
    "developer-only":{view:"developer",endpoints:{developer:{api:"/read/api"}},actions:{developerCheck:"/developer/check"}},
    "registrar-only":{view:"registrar",endpoints:{},actions:{onboardingCase:"/onboarding/case",onboardingTracking:"/onboarding/tracking"},registrarRole:"onboarding.verify"},
    "checker-only":{view:"registrar",endpoints:{},actions:{onboardingCase:"/onboarding/case"},registrarRole:"onboarding.checker"},
    "incident-operator":{view:"operator",endpoints:{operator:{incidents:"/read/incident-fixture"}},actions:{governance:"/action/governance"},governanceOperations:["pause","daily-statistics"]},
    "incident-oversight":{view:"oversight",endpoints:{oversight:{incidents:"/read/incident-fixture"}}},
    "operator-only":{view:"operator",endpoints:{operator:{network:"/read/network-telemetry",durableTelemetry:"/read/durable-telemetry"}},telemetryMode:"signed"},
    "oversight-only":{view:"oversight",endpoints:{oversight:{reconciliation:"/read/reconciliation"}}},
    "multi-currency":{view:"participant",endpoints:{participant:{liquidity:"/read/liquidity-ngn"}},inquiries:{claimStatus:"/inquiry/claimStatus",claimLocalDispatch:"/inquiry/claimLocalDispatch"},actions:{claimSubmit:"/action/claim-submit"},settlementCurrency:"NGN",identitySchemeLabel:"NIN"},
    "fx-ngn":{view:"platform",endpoints:{platform:{}},actions:{platformFxRequest:"/platform/fx/request"},settlementCurrency:"NGN"},
    "onboarding-verify":{view:"registrar",endpoints:{},actions:{onboarding:"/onboarding/verify"},registrarRole:"onboarding.verify",limits:{maxUploadBytes:1024}},
    "maker-compliance":{view:"registrar",endpoints:{},actions:{onboardingCompliance:"/onboarding/compliance"},registrarRole:"onboarding.maker"},
    "error-modes":{view:"participant",endpoints:{participant:{liquidity:"/read/err-429",events:"/read/err-504",risk:"/read/err-400",directory:"/read/err-409"}}}
   }[mode];
   if(dedicated){
    const {view,...rest}=dedicated;
    json({schema:"ipn-portal-session-v1",identity:{displayName:"Browser test institution",scope},environment:"test-only",views:[view],...rest});return;
   }
   const participant={liquidity:"/read/liquidity",events:"/read/events",risk:"/read/risk"};
   const operator={network:"/read/network"};
   const oversight={reconciliation:"/read/reconciliation"};
   const developer={api:"/read/api"};
   const views=mode==="narrow"?["participant"]:["participant","operator","oversight","developer"];
   const all={participant,operator,oversight,developer};
   json({schema:"ipn-portal-session-v1",identity:{displayName:"Browser test institution",scope},environment:"test-only",
    views,endpoints:Object.fromEntries(views.map(v=>[v,all[v]])),inquiries:{request:"/inquiry/request",finality:"/inquiry/finality"},workflows:{participant:{review:"/institution/review"}}});return;
  }
  if(mode==="denied"){json({},401);return;}
  if(req.headers["x-ipn-portal-scope"]!==scope){json({},403);return;}
  if(req.method==="GET"){
   switch(url.pathname){
    case "/read/liquidity":json({schema:"ipn-portal-native-read-v1",scope:mode==="foreign"?foreign:scope,section:"liquidity",cursor:"0",asOf:stamp,nativeBodyBase64:Buffer.from(JSON.stringify({available:"9999999999999999.0001",reserved:"0.0000",currency:"GHS"})).toString("base64")});return;
    case "/read/liquidity-ngn":json({schema:"ipn-portal-native-read-v1",scope,section:"liquidity",cursor:"0",asOf:stamp,nativeBodyBase64:Buffer.from(JSON.stringify({available:"50000.0000",reserved:"100.0000",currency:"NGN"})).toString("base64")});return;
    case "/read/err-429":json({error:"rate_limited"},429);return;
    case "/read/err-504":json({error:"timeout"},504);return;
    case "/read/err-400":json({error:"bad_request"},400);return;
    case "/read/err-409":json({error:"conflict"},409);return;
    case "/read/events":{
     const cursor=url.searchParams.get("cursor");
     if(cursor===null){data({events:[{sequence:"9007199254740993",transferId:receipt,kind:"RESERVED",amount:"2.0000",currency:"GHS"},{sequence:"9007199254740994",transferId:second,kind:"SETTLED",amount:"3.0000",currency:"GHS"}],nextCursor:"9007199254740994"});return;}
     assert.equal(cursor,"9007199254740994");data({events:[{sequence:"9007199254740995",transferId:"next-page-only",kind:"SETTLED"}],nextCursor:"9007199254740995"});return;
    }
    case "/read/risk":data({alerts:[{transferId:receipt,reason:"<img src=x onerror=alert(1)>",reviewState:"PENDING",amount:"2.0000",currency:"GHS"}]});return;
    case "/read/network":data({online:17});return;
    case "/read/network-telemetry":{
     assert.equal(mode,"operator-only");
     const body={schema:"ipn-network-telemetry-v1",startedAt:stamp,sources:[{source:"fixture-clearing",role:"clearing",observedAt:stamp,health:"UP",pool:null,processHistogram:null,receiptWindowSeconds:null,receipts:[]}]};
     json({schema:"ipn-portal-observation-v1",scope,section:"network-telemetry",asOf:stamp,dataBase64:Buffer.from(JSON.stringify(body)).toString("base64")});return;
    }
    case "/read/durable-telemetry":{
     assert.equal(mode,"operator-only");
     const empty={count:"0",truncated:false,sampleAgeMs:null};
     const body={schema:"ipn-durable-telemetry-v1",from:new Date(Date.parse(stamp)-10000).toISOString(),until:stamp,intervalMs:"10000",postingsBefore:"100",postingsAfter:"125",rowCap:"10",authority:empty,dispatch:empty,outstanding:empty,lockBackends:"0",lockSampleAgeMs:null};
     json({schema:"ipn-portal-observation-v1",scope,section:"durable-telemetry",asOf:stamp,dataBase64:Buffer.from(JSON.stringify(body)).toString("base64")});return;
    }
    case "/read/incident-fixture":data({incidents:[{participant:"BANK-A",sequence:"1",action:"ALERT"},{participant:"*",sequence:"2",action:"ALERT"}]});return;
    case "/read/reconciliation":data({checks:[{check:"test-only check",status:"PASS"}]});return;
    case "/read/api":data({endpoints:[{method:"POST",path:"/v1/messages",operation:"pacs.008"}]});return;
   }
  }
  if(req.method==="POST"&&["/platform/status","/developer/check","/onboarding/case"].includes(url.pathname)){
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<2048);}
   assert.equal(req.headers["content-type"],"text/plain");
   const [kind,id,...rest]=body.split("|");
   assert.match(id,/^[0-9a-f-]{36}$/);
   if(url.pathname==="/platform/status"){
    assert.equal(mode,"platform-only");assert.equal(req.headers["x-ipn-portal-intent"],"platform-status");assert.ok(["payout","batch"].includes(kind));assert.equal(rest.length,0);
    const payout={claimId:second,amount:"12.5000",currency:"GHS",expiresAt:stamp,status:kind==="payout"&&id===second?"LOCAL_NONCREDIT_ATTESTED":"INTERBANK_SETTLED"};
    if(kind==="payout"&&id===missing)await sleep(250);
    json({schema:"ipn-platform-status-v1",scope:kind==="payout"&&id===missing?foreign:scope,reference:id,kind,asOf:stamp,outcome:"found",bodyBase64:Buffer.from(JSON.stringify(kind==="batch"?{batchId:id,items:[{ordinal:1,reference:receipt,payout}]}:payout)).toString("base64")});return;
   }
   if(url.pathname==="/developer/check"){
    assert.equal(mode,"developer-only");assert.equal(req.headers["x-ipn-portal-intent"],"developer-check");assert.equal(kind,"connection");assert.equal(rest.length,0);
    json({schema:"ipn-developer-check-v1",scope,reference:id,kind,participant:"BANK-A",configuredIngressKey:"key-1",asOf:stamp,outcome:"VERIFIED_DIRECTORY_RESPONSE"});return;
   }
   assert.ok(["registrar-only","checker-only"].includes(mode));assert.equal(req.headers["x-ipn-portal-intent"],"onboarding-case");assert.equal(kind,"lookup");assert.equal(rest.length,0);
   json({schema:"ipn-portal-case-v1",scope,reference:id,state:"INTAKE_RECORDED",participant:"BANK-A",category:"BANK",registration:"REG-1",recordedAt:stamp});return;
  }
  if(req.method==="POST"&&url.pathname==="/onboarding/verify"){
   assert.equal(mode,"onboarding-verify");assert.equal(req.headers["x-ipn-portal-intent"],"onboarding-proof");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<2048);}
   const nl=body.indexOf("\n"),challengeId=body.slice(0,nl),proof=body.slice(nl+1);
   const digest=createHash("sha256").update(Buffer.from(proof,"ascii")).digest("hex");
   json({schema:"ipn-portal-onboarding-v1",scope,challengeId,asOf:stamp,outcome:"PROOF_VERIFIED",participant:"BANK-NEW",keyId:"key-new",ticket:"TKT-1",digest,certificateFingerprint:"b".repeat(64),validFrom:new Date(Date.parse(stamp)-60000).toISOString(),validUntil:new Date(Date.parse(stamp)+3600000).toISOString()});return;
  }
  if(req.method==="POST"&&url.pathname==="/onboarding/compliance"){
   assert.equal(mode,"maker-compliance");assert.equal(req.headers["x-ipn-portal-intent"],"onboarding-compliance");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<2048);}
   const parts=body.split("|"),op=parts[0],ref=parts[1];
   if(op==="lookup"){json({schema:"ipn-portal-compliance-v1",scope,reference:ref,caseDigest:"d".repeat(64),maker:null,checker:null});return;}
   if(op==="proof"){json({schema:"ipn-portal-handoff-v1",scope,reference:ref,state:"PROOF_VERIFIED",proofDigest:"a".repeat(64),participant:"BANK-A",keyId:"key-1",challengeId:ref,asOf:stamp,challengeExpires:new Date(Date.parse(stamp)+3600000).toISOString(),validUntil:new Date(Date.parse(stamp)+7200000).toISOString()});return;}
   if(op==="propose"){json({schema:"ipn-portal-compliance-v1",scope,reference:ref,caseDigest:"d".repeat(64),maker:{digest:"e".repeat(64),proofDigest:parts[3],evidence:parts[4],decision:parts[5],staff:"maker-1",recordedAt:stamp},checker:null});return;}
   json({},400);return;
  }
  if(req.method==="POST"&&url.pathname==="/action/governance"){
   assert.equal(mode,"incident-operator");assert.equal(req.headers["x-ipn-portal-intent"],"operator-governance");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const [op,id,p1,p2,p3]=body.split("|");assert.match(id,/^[0-9a-f-]{36}$/);
   if(op==="daily-statistics"){
    const report={schema:"ipn-structured-report-v1",operation:"daily-statistics",asOf:stamp,columns:["day","submitted","settled","rejected","in_flight","settled_value","median_settle_ms","p95_settle_ms","participants_active"],rows:[["2026-01-01","10","9","1","0","500.0000","12.0","30.0","2"]]};
    json({schema:"ipn-portal-governance-v1",scope,operation:op,requestId:id,state:"READ",outputBase64:Buffer.from(JSON.stringify(report)).toString("base64")});return;
   }
   assert.deepEqual([op,p1,p2,p3],["pause","","BANK-A","INC-TEST"]);
   json({schema:"ipn-portal-governance-v1",scope,operation:op,requestId:id,state:"COMMITTED",outputBase64:Buffer.from("Test fixture receipt").toString("base64")});return;
  }
  if(req.method==="POST"&&["/platform/batch/submit","/platform/payout/submit"].includes(url.pathname)){json({},403);return;}
  if(req.method==="POST"&&url.pathname==="/platform/fx/request"){
   assert.ok(["fx-intake","fx-ngn"].includes(mode));assert.equal(req.headers["x-ipn-portal-intent"],"platform-fx-request");
   assert.equal(req.headers["content-type"],"text/plain");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const targetCurrency=mode==="fx-ngn"?"NGN":"GHS",expectedSrc=mode==="fx-ngn"?"GHS":"USD";
   assert.equal(body,[receipt,second,missing,expectedSrc,"100.01"].join("|"));
   const terms={quoteId:receipt,claimId:second,reference:missing,sourceCurrency:expectedSrc,targetCurrency,sourceAmount:"100.0100",rate:null,grossGhs:null,markupBps:null,markupGhs:null,netGhs:null,expiresAt:null,status:"PENDING_QUOTE"};
   json({schema:"ipn-platform-status-v1",scope,reference:receipt,kind:"fx",asOf:stamp,outcome:"found",bodyBase64:Buffer.from(JSON.stringify(terms)).toString("base64")});return;
  }
  if(req.method==="POST"&&url.pathname==="/bank-review"){
   assert.equal(mode,"review-only");assert.equal(req.headers["x-ipn-portal-intent"],"bank-review");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const q=JSON.parse(body);assert.deepEqual(q,{transferId:receipt,decision:"DENY",grantId:second});reviewRequests++;
   if(holdReview){await new Promise(resolve=>{releaseReview=resolve;const cb=reviewArrived;reviewArrived=null;cb?.();});}
   json({schema:"ipn-portal-review-v1",scope,transferId:receipt,requestId:second,state:"QUEUED"});return;
  }
  if(req.method==="POST"&&url.pathname==="/inquiry/review"){
   assert.equal(mode,"review-only");assert.equal(req.headers["x-ipn-portal-intent"],"read-only-inquiry");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const q=JSON.parse(body);assert.equal(q.kind,"review");
   json({schema:"ipn-portal-inquiry-v1",scope,kind:q.kind,reference:q.reference,asOf:stamp,outcome:"found",data:{processing:"COMPLETE",requestId:q.reference,outcome:"DENIED"}});return;
  }
  if(req.method==="POST"&&url.pathname==="/action/claim-submit"){
   assert.equal(mode,"claim-submit");assert.equal(req.headers["x-ipn-portal-intent"],"claim-submit");assert.equal(req.headers["content-type"],"text/plain");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   assert.equal(body,"redeem|"+receipt);
   json({schema:"ipn-portal-claim-submission-v1",scope,action:"redeem",requestId:receipt,state:"QUEUED"});return;
  }
  if(req.method==="POST"&&url.pathname==="/inquiry/claimLocalDispatch"){
   assert.ok(["claim-reader","multi-currency"].includes(mode));assert.equal(req.headers["x-ipn-portal-intent"],"read-only-inquiry");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const q=JSON.parse(body);assert.equal(q.kind,"claimLocalDispatch");
   const ccy=mode==="multi-currency"?"NGN":"GHS";
   const state=q.reference===missing?"LOCAL_NONCREDIT_ATTESTED":"LOCAL_CREDIT_ATTESTED";
   json({schema:"ipn-portal-inquiry-v1",scope,kind:q.kind,reference:q.reference,asOf:stamp,outcome:"found",data:{claimId:missing,attemptId:q.reference,receiver:"BANK-A",amount:"100.0000",currency:ccy,dispatchedAt:stamp,postUntil:null,action:"INQUIRY_ONLY",state}});return;
  }
  if(req.method==="POST"&&url.pathname==="/inquiry/claimResult"){
   assert.equal(mode,"claim-reader");assert.equal(req.headers["x-ipn-portal-intent"],"read-only-inquiry");
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const q=JSON.parse(body);assert.equal(q.kind,"claimResult");
   const result=q.reference===receipt?{processing:"COMPLETE",requestId:receipt,operation:"ipn.claim.redeem",outcome:"COMPLETED",error:null,result:{claimId:missing,attemptId:second,state:"AUTHORIZED_NOT_PAID",usableUntil:stamp}}:{processing:"QUEUED",requestId:q.reference};
   json({schema:"ipn-portal-inquiry-v1",scope,kind:q.kind,reference:q.reference,asOf:stamp,outcome:"found",data:result});return;
  }
  if(req.method==="POST"&&url.pathname==="/inquiry/request"){
   assert.equal(url.search,"");assert.equal(req.headers["x-ipn-portal-intent"],"read-only-inquiry");assert.equal(req.headers["x-ipn-portal-scope"],scope);
   let body="";for await(const chunk of req){body+=chunk;assert.ok(body.length<1024);}
   const q=JSON.parse(body);assert.equal(q.kind,"request");inquiryRequests++;
   if(q.reference===missing)json({schema:"ipn-portal-inquiry-v1",scope,kind:q.kind,reference:q.reference,asOf:stamp,outcome:"absent",data:{}});
   else json({schema:"ipn-portal-native-inquiry-v1",scope,kind:q.kind,reference:q.reference,asOf:stamp,nativeStatus:202,nativeBodyBase64:Buffer.from('{"processing":"QUEUED"}').toString("base64")});return;
  }
  json({},404);
 }catch(e){console.error("test host:",e);res.writeHead(500);res.end();}
});
const real=process.env.IPN_REAL_PORTAL_BROWSER==="1";
let realUrl,realReference;
if(real){
 let input="";for await(const chunk of process.stdin){input+=chunk;if(input.length>2048)throw Error("Oversized test input");}
 [realUrl,realReference]=input.trim().split("\n");
 const u=new URL(realUrl);
 assert.equal(u.protocol,"http:");assert.equal(u.hostname,"127.0.0.1");assert.ok(u.port);
 assert.match(realReference,/^[0-9a-f-]{36}$/);
}else{server.listen(0,"127.0.0.1");await once(server,"listening");}
const origin=real?new URL(realUrl).origin:"http://127.0.0.1:"+server.address().port;
const profile=await mkdtemp(join(tmpdir(),"ipn-browser-"));
const executable=process.env.IPN_TEST_CHROME||"google-chrome";
let chrome,ws;
try{
 chrome=spawn(executable,["--headless=new","--disable-gpu","--no-first-run","--no-default-browser-check","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{stdio:["ignore","ignore","pipe"]});
 let launchError,starting=true,launchDiagnostics="";
 chrome.on("error",e=>{launchError=e;});
 chrome.stderr.on("data",chunk=>{if(starting)launchDiagnostics=(launchDiagnostics+chunk.toString()).slice(-4096);});
 async function until(fn,label,ms=12000){
  const stop=Date.now()+ms;
  while(Date.now()<stop){if(launchError)throw launchError;if(chrome.exitCode!==null||chrome.signalCode!==null)throw Error("Chrome exited before "+label+(starting?"\n"+launchDiagnostics:""));const v=await fn();if(v)return v;await sleep(80);}
  throw new Error("Timed out: "+label+(starting?"\n"+launchDiagnostics:""));
 }
 const port=await until(async()=>{try{const value=Number((await readFile(join(profile,"DevToolsActivePort"),"utf8")).split("\n")[0]);return Number.isInteger(value)&&value>=1&&value<=65535?value:0;}catch{return 0;}},"Chrome debug port",30000);
 const tabs=await until(async()=>{try{const reply=await fetch("http://127.0.0.1:"+port+"/json/list",{signal:AbortSignal.timeout(1000)});if(!reply.ok)return null;const data=await reply.json();return Array.isArray(data)&&data.some(x=>x.type==="page")?data:null;}catch{return null;}},"Chrome page discovery");
 starting=false;launchDiagnostics="";
 const tab=tabs.find(x=>x.type==="page");assert.ok(tab);
 ws=new WebSocket(tab.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{ws.addEventListener("open",resolve,{once:true});ws.addEventListener("error",reject,{once:true});});
 let sequence=0;const pending=new Map();
 ws.addEventListener("message",e=>{const r=JSON.parse(e.data);const p=pending.get(r.id);if(p){pending.delete(r.id);r.error?p.reject(Error(r.error.message)):p.resolve(r.result);}});
 function cmd(method,params={}){const id=++sequence;return new Promise((resolve,reject)=>{pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});}
 async function evaluate(expression){const r=await cmd("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
 async function waitText(value){await until(()=>evaluate("document.body?.innerText.includes("+JSON.stringify(value)+")"),value);}
 async function clickText(value){assert.equal(await evaluate("(()=>{const b=[...document.querySelectorAll('button')].find(e=>e.textContent==="+JSON.stringify(value)+");if(!b)return false;b.click();return true})()"),true);}
 await cmd("Page.enable");await cmd("Runtime.enable");await cmd("Page.navigate",{url:real?realUrl:origin+"/"});
 if(real){
  await waitText("Read-only view");await waitText("Synthetic Bank B");
  assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),1);
  assert.equal(await evaluate("document.querySelector('#content').innerText.includes('Unable to retrieve data')"),false);
  assert.ok(await evaluate("[...document.querySelectorAll('.card strong')].some(e=>/^[A-Z]{3} [0-9,]+\\.[0-9]{4}$/.test(e.textContent))"));
  await evaluate("(()=>{const i=document.querySelector('#inquiry-request');i.value="+JSON.stringify(realReference)+";i.dispatchEvent(new Event('input'));i.parentElement.querySelector('button').click();return true})()");
  await waitText("Source timestamp:");
  assert.ok(await evaluate("document.querySelector('#content').innerText.includes('QUEUED')||document.querySelector('#content').innerText.includes('COMPLETE')"));
  assert.equal(await evaluate("localStorage.length+sessionStorage.length"),0);
  console.log("PASS: Chromium -> disposable loopback harness -> existing Java client -> real mTLS IPN gateway -> PostgreSQL");
 }else{
 await waitText("GHS 9,999,999,999,999,999.0001");await waitText("Read-only view");await waitText(receipt);
 assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),4);
 assert.equal(await evaluate("document.querySelectorAll('img').length"),0); // HTML in test alert is rendered as text.
 await waitText("<img src=x onerror=alert(1)>");
 await evaluate("document.querySelector('button[aria-label=\"View record in Transaction events\"]').click()");
 await waitText("Transaction events — record details");
 assert.equal(await evaluate("document.querySelector('dialog').open"),true);
 await clickText("Check settlement evidence");
 assert.equal(await evaluate("document.querySelector('#inquiry-finality').value"),receipt);
 assert.equal(await evaluate("document.querySelectorAll('dialog').length"),0);
 await evaluate("document.querySelector('button[aria-label=\"View record in Fraud review queue\"]').click()");
 await waitText("Fraud review queue — record details");
 await clickText("Close");
 assert.equal(await evaluate("document.querySelectorAll('dialog').length"),0);
 assert.equal(await evaluate("localStorage.length+sessionStorage.length"),0);
 await evaluate("(()=>{const s=document.querySelector('input[aria-label=\"Search Transaction events\"]');s.value="+JSON.stringify(second)+";s.dispatchEvent(new Event('input'));return true})()");
 await waitText("1 of 2 records on this page");
 await clickText("Next page");await waitText("next-page-only");
 await clickText("Previous page");await waitText(second);
 const lookup=async id=>{await evaluate("(()=>{const i=document.querySelector('#inquiry-request');i.value="+JSON.stringify(id)+";i.dispatchEvent(new Event('input'));i.parentElement.querySelector('button').click();return true})()");};
 await lookup("invalid");await waitText("Enter the original canonical UUID.");assert.equal(inquiryRequests,0);
 await lookup(receipt);await waitText("QUEUED");assert.equal(inquiryRequests,1);
 await lookup(missing);await waitText("The financial outcome is not established.");assert.equal(inquiryRequests,2);
 await clickText("Network operations");await waitText("Participants online");await waitText("Read-only view");
 assert.equal(await evaluate("document.querySelector('#content').innerText.includes("+JSON.stringify(receipt)+")"),false);
 await clickText("Regulatory oversight");await waitText("test-only check");await waitText("Read-only view");
 await clickText("Developer integration");await waitText("pacs.008");await waitText("Read-only view");
 mode="narrow";await clickText("Refresh data");await waitText("Institution overview");await waitText("Read-only view");
 assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),1);
 mode="foreign";await clickText("Refresh data");await waitText("scope mismatch");
 assert.equal(await evaluate("document.querySelector('#content').childElementCount"),0);
 assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),0);
 mode="normal";await clickText("Reconnect");await waitText("Read-only view");await waitText(receipt);
 // Dedicated manifests exercise the actual isolated modes, not only the older multi-view fixture.
 async function dedicatedMode(name,title,status="Read-only view"){
  mode=name;await clickText("Reconnect");await waitText(title);await waitText(status);
  assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),1);
 }
 async function fill(id,value){
  await evaluate("(()=>{const i=document.getElementById("+JSON.stringify(id)+");i.value="+JSON.stringify(value)+";i.dispatchEvent(new Event('input'));return true})()");
 }
 await dedicatedMode("operator-only","Network operational telemetry");assert.equal(await evaluate("document.querySelector(\'#content\').innerText.includes(\'Settlement records\')"),false);await waitText("fixture-clearing");await waitText("2.50");
 await dedicatedMode("incident-operator","Published security incident page","Authorized governance workspace");await waitText("BANK-A");
 const beforePause=counts["/action/governance"]||0;
 await evaluate("[...document.querySelectorAll('button[aria-label=\"View record in Published security incident page\"]')][0].click()");
 await clickText("Prepare participant pause");
 assert.equal(await evaluate("document.querySelector('#gov-field-1').value"),"BANK-A");
 assert.equal(await evaluate("document.querySelector('#gov-confirm').value"),"");
 assert.equal(counts["/action/governance"]||0,beforePause);
 await fill("gov-field-2","INC-TEST");await fill("gov-confirm","pause BANK-A");await fill("gov-field-1","BANK-B");
 assert.equal(await evaluate("document.querySelector('#gov-confirm').value"),"");
 await clickText("Execute selected operation");await waitText("Type the exact confirmation phrase.");assert.equal(counts["/action/governance"]||0,beforePause);
 await fill("gov-field-1","*");await fill("gov-confirm","pause BANK-A");await clickText("Execute selected operation");await waitText("Type the exact confirmation phrase.");
 assert.equal(counts["/action/governance"]||0,beforePause);
 await evaluate("[...document.querySelectorAll('button[aria-label=\"View record in Published security incident page\"]')][1].click()");
 assert.equal(await evaluate("document.querySelector('dialog').innerText.includes('Prepare participant pause')"),false);await clickText("Close");
 await fill("gov-field-1","BANK-A");await fill("gov-confirm","pause BANK-A");
 await clickText("Execute selected operation");await waitText("Test fixture receipt");assert.equal(counts["/action/governance"],beforePause+1);
 // Bug 4 regression: execute button re-enables on input edit without switching operation dropdown
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Execute selected operation').disabled"),true);
 await fill("gov-field-1","BANK-B");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Execute selected operation').disabled"),false);
 // Bug 6 regression: governance report table is NOT inside role="status" live region
 await evaluate("(()=>{const s=document.querySelector('#gov-operation');s.value='daily-statistics';s.dispatchEvent(new Event('change'));return true})()");
 await fill("gov-field-0","2026-01-01");await fill("gov-field-1","2026-01-01");
 await clickText("Execute selected operation");await waitText("500.0000");
 assert.equal(await evaluate("document.querySelector('[role=\"status\"] table')===null"),true);
 assert.equal(await evaluate("document.querySelector('.governance-result table')!==null"),true);
 await dedicatedMode("incident-oversight","Published security incident page");await waitText("BANK-A");
 await evaluate("[...document.querySelectorAll('button[aria-label=\"View record in Published security incident page\"]')][0].click()");
 assert.equal(await evaluate("document.querySelector('dialog').innerText.includes('Prepare participant pause')"),false);await clickText("Close");
 await dedicatedMode("oversight-only","Regulatory oversight");await waitText("test-only check");
 await dedicatedMode("developer-only","Native integration contract");await clickText("Check signed connection");await waitText("Signed directory response verified by connector");
 await dedicatedMode("registrar-only","Institutional application intake","Authorized onboarding workspace");await fill("case-lookup",receipt);await clickText("Find recorded case");await waitText("REG-1");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Record application').disabled"),false);
 await clickText("Open provisioning tracking");assert.equal(await evaluate("document.querySelector('#tracking-case').value"),receipt);
 await dedicatedMode("checker-only","Institutional application intake","Authorized onboarding workspace");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Record application').disabled"),true);
 await fill("case-lookup",receipt);await clickText("Find recorded case");await waitText("REG-1");
 await dedicatedMode("claim-submit","Submit independently verified claim evidence","Authorized claim submission workspace");
 await fill("claim-action","redeem");await fill("claim-request",receipt);
 await clickText("Submit authorized claim request");await waitText("Confirm independent institution authorization before submitting.");
 assert.equal(counts["/action/claim-submit"]||0,0);
 await evaluate("document.querySelector('#claim-submit-confirm').checked=true");await fill("claim-request",receipt);
 assert.equal(await evaluate("document.querySelector('#claim-submit-confirm').checked"),false);
 await evaluate("document.querySelector('#claim-submit-confirm').checked=true");
 await clickText("Submit authorized claim request");await waitText("Request queued for independent verification; not paid.");
 assert.equal(counts["/action/claim-submit"],1);
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Submit authorized claim request').disabled"),true);
 await clickText("Check original claim request result");assert.equal(await evaluate("document.querySelector('#inquiry-claimResult').value"),receipt);
 // Bug 5 regression: Reset ("New request") button appears and re-enables cleared controls
 await clickText("New request");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Submit authorized claim request').disabled"),false);
 assert.equal(await evaluate("document.querySelector('#claim-request').value"),"");
 await dedicatedMode("claim-reader","Claim request result");
 assert.equal(await evaluate("document.querySelector('#claim-request')===null"),true);
 await fill("inquiry-claimResult",receipt);
 await evaluate("document.querySelector('#inquiry-claimResult').parentElement.querySelector('button').click()");
 await waitText("AUTHORIZED_NOT_PAID");await clickText("Check redemption attempt status");
 assert.equal(await evaluate("document.querySelector('#inquiry-claimStatus').value"),second);
 assert.equal(counts["/inquiry/claimStatus"]||0,0);
 await fill("inquiry-claimLocalDispatch",second);
 await evaluate("document.querySelector('#inquiry-claimLocalDispatch').parentElement.querySelector('button').click()");
 await waitText("Customer credit attested; release completion not established");
 await clickText("Check current redemption status");
 assert.equal(await evaluate("document.querySelector('#inquiry-claimStatus').value"),second);
 assert.equal(counts["/inquiry/claimStatus"]||0,0);
 // LOCAL_NONCREDIT_ATTESTED rendering in claim-reader
 await fill("inquiry-claimLocalDispatch",missing);
 await evaluate("document.querySelector('#inquiry-claimLocalDispatch').parentElement.querySelector('button').click()");
 await waitText("LOCAL_NONCREDIT_ATTESTED");await waitText("Not credited; funds remain held, no retry");
 await fill("inquiry-claimResult",missing);
 await evaluate("document.querySelector('#inquiry-claimResult').parentElement.querySelector('button').click()");
 await waitText("Awaiting independent evidence verification");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].some(b=>b.textContent==='Check redemption attempt status')"),false);
 await dedicatedMode("review-only","Fraud review queue","Authorized review workspace");
 await fill("review-transfer",missing);await fill("review-grant",second);
 await evaluate("document.querySelector('select[aria-label=\"Bank review decision\"]').value='APPROVE';document.querySelector('#review-confirm').checked=true");
 await evaluate("document.querySelector('button[aria-label=\"View record in Fraud review queue\"]').click()");
 await clickText("Prepare sending-bank review");
 assert.deepEqual(await evaluate("[document.querySelector('#review-transfer').value,document.querySelector('#review-grant').value,document.querySelector('select[aria-label=\"Bank review decision\"]').value,document.querySelector('#review-confirm').checked]"),[receipt,"","",false]);
 assert.equal(reviewRequests,0);
 await clickText("Submit authorized review");await waitText("Enter canonical UUIDs.");assert.equal(reviewRequests,0);
 await fill("review-grant",second);
 await evaluate("document.querySelector('select[aria-label=\"Bank review decision\"]').value='DENY';document.querySelector('#review-confirm').checked=true");
 await clickText("Submit authorized review");await waitText("Review queued; not settlement.");assert.equal(reviewRequests,1);
 await clickText("Open original review receipt inquiry");assert.equal(await evaluate("document.querySelector('#inquiry-review').value"),second);
 await clickText("New request");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Submit authorized review').disabled"),false);
 assert.equal(await evaluate("document.querySelector('#review-grant').value"),"");
 // CHAL2-01 regression: visibilitychange (hidden -> visible) during in-flight mutation must not brick subsequent read-only inquiries
 holdReview=true;
 const arrived1=new Promise(r=>{reviewArrived=r;});
 await fill("review-transfer",receipt);await fill("review-grant",second);
 await evaluate("document.querySelector('select[aria-label=\"Bank review decision\"]').value='DENY';document.querySelector('#review-confirm').checked=true");
 await clickText("Submit authorized review");
 await arrived1;
 await evaluate("(()=>{window.__vis='hidden';Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>window.__vis});document.dispatchEvent(new Event('visibilitychange'));window.__vis='visible';document.dispatchEvent(new Event('visibilitychange'));return true})()");
 holdReview=false;releaseReview();releaseReview=null;
 await waitText("Review queued; not settlement.");
 await clickText("Open original review receipt inquiry");
 await evaluate("document.querySelector('#inquiry-review').parentElement.querySelector('button').click()");
 await waitText("COMPLETE");
 assert.equal(counts["/inquiry/review"],1);
 // CHAL2-01 secondary: if mutation completes while tab is still hidden, session must invalidate on completion and reconnect on return
 await clickText("New request");
 holdReview=true;
 const arrived2=new Promise(r=>{reviewArrived=r;});
 await fill("review-transfer",receipt);await fill("review-grant",second);
 await evaluate("document.querySelector('select[aria-label=\"Bank review decision\"]').value='DENY';document.querySelector('#review-confirm').checked=true");
 await clickText("Submit authorized review");
 await arrived2;
 await evaluate("(()=>{window.__vis='hidden';document.dispatchEvent(new Event('visibilitychange'));return true})()");
 holdReview=false;releaseReview();releaseReview=null;
 await waitText("Workspace hidden. Reconnect on return.");
 assert.equal(await evaluate("document.querySelector('#content').childElementCount"),0);
 await evaluate("(()=>{window.__vis='visible';document.dispatchEvent(new Event('visibilitychange'));delete document.visibilityState;return true})()");
 await waitText("Authorized review workspace");
 for(const unsafe of ["batch-intake","payout-intake"]){
  mode=unsafe;await clickText("Reconnect");await waitText("No authorized browser data interface is connected");
  assert.equal(await evaluate("document.querySelector('#payout-card,#batch-intake-rows')===null"),true);
  assert.equal(await evaluate("document.querySelector('#content').childElementCount"),0);
 }
 assert.equal(counts["/platform/batch/submit"]||0,0);assert.equal(counts["/platform/payout/submit"]||0,0);
 await dedicatedMode("fx-intake","Request an FX quote","Authorized FX intake workspace");
 assert.equal(await evaluate("document.querySelector('#platform-payout')===null"),true);
 for(const [id,v] of [["fx-quote-id",receipt],["fx-claim-id",second],["fx-business-id",missing],["fx-currency","USD"],["fx-amount","100.01"]])await fill(id,v);
 await clickText("Request authorized quote");await waitText("Record the original references and terms before submitting.");
 assert.equal(counts["/platform/fx/request"]||0,0);
 await evaluate("document.querySelector('#fx-retained').checked=true");await fill("fx-amount","100.01");
 assert.equal(await evaluate("document.querySelector('#fx-retained').checked"),false);
 await evaluate("document.querySelector('#fx-retained').checked=true");
 await clickText("Request authorized quote");await waitText("PENDING_QUOTE");
 assert.equal(counts["/platform/fx/request"],1);
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Request authorized quote').disabled"),true);
 await clickText("New request");
 assert.equal(await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Request authorized quote').disabled"),false);
 assert.equal(await evaluate("document.querySelector('#fx-quote-id').value"),"");
 await dedicatedMode("platform-only","Platform payment monitoring");
 assert.equal(await evaluate("document.querySelector('#fx-quote-id,#payout-card')===null"),true);
 await fill("platform-payout",receipt);
 await evaluate("document.getElementById('platform-payout').parentElement.querySelector('button').click()");
 await waitText("Interbank settlement; beneficiary credit not yet attested");
 // LOCAL_NONCREDIT_ATTESTED in platform-only
 await fill("platform-payout",second);
 await evaluate("document.getElementById('platform-payout').parentElement.querySelector('button').click()");
 await waitText("LOCAL_NONCREDIT_ATTESTED");await waitText("Not credited; funds remain held, no retry");
 await fill("platform-batch",missing);
 await evaluate("document.getElementById('platform-batch').parentElement.querySelector('button').click()");
 await waitText("Inspect payout");await fill("platform-payout",second);
 const beforeDrill=counts["/platform/status"];
 await clickText("Inspect payout");assert.equal(await evaluate("document.querySelector('#platform-payout').value"),receipt);
 assert.equal(counts["/platform/status"],beforeDrill);
 // Multi-currency (NGN) & custom identitySchemeLabel (NIN) rendering
 await dedicatedMode("multi-currency","Submit independently verified claim evidence","Authorized claim submission workspace");
 await waitText("NGN 50,000.0000");await waitText("NIN redemption status");
 assert.equal(await evaluate("document.querySelector('#content').innerText.includes('Ghana Card')"),false);
 assert.equal(await evaluate("document.querySelector('#content').innerText.includes('GHS')"),false);
 await fill("inquiry-claimLocalDispatch",second);
 await evaluate("document.querySelector('#inquiry-claimLocalDispatch').parentElement.querySelector('button').click()");
 await waitText("NGN 100.0000");
 // Multi-currency FX intake: rejects domestic NGN, accepts foreign GHS
 await dedicatedMode("fx-ngn","Request an FX quote","Authorized FX intake workspace");
 for(const [id,v] of [["fx-quote-id",receipt],["fx-claim-id",second],["fx-business-id",missing],["fx-currency","NGN"],["fx-amount","100.01"]])await fill(id,v);
 await evaluate("document.querySelector('#fx-retained').checked=true");
 await clickText("Request authorized quote");await waitText("non-NGN currency code");
 await fill("fx-currency","GHS");await evaluate("document.querySelector('#fx-retained').checked=true");
 await clickText("Request authorized quote");await waitText("Gross NGN");
 // Onboarding file upload & maxUploadBytes rejection
 await dedicatedMode("onboarding-verify","Verify institutional credential package","Authorized onboarding workspace");
 await fill("onboarding-id",receipt);
 await evaluate("(()=>{const dt=new DataTransfer();dt.items.add(new File(['X'.repeat(2048)],'big.req',{type:'text/plain'}));const f=document.querySelector('#onboarding-file');f.files=dt.files;f.dispatchEvent(new Event('change'));return true})()");
 await clickText("Verify proof of possession");await waitText("no larger than 1 KiB");
 await evaluate("(()=>{const dt=new DataTransfer();dt.items.add(new File(['VALID-ASCII-PROOF'],'req.txt',{type:'text/plain'}));const f=document.querySelector('#onboarding-file');f.files=dt.files;f.dispatchEvent(new Event('change'));return true})()");
 await clickText("Verify proof of possession");await waitText("Both signatures verified against the original challenge.");await waitText("BANK-NEW");
 // Compliance maker workflow & non-stacking validation error (Bug 3)
 await dedicatedMode("maker-compliance","Independent compliance review","Authorized onboarding workspace");
 await fill("compliance-case",receipt);await clickText("Load case review");await waitText("d".repeat(64));
 await clickText("Record recommendation");await clickText("Record recommendation");await clickText("Record recommendation");
 await waitText("Valid independent evidence identifiers and recommendation required.");
 assert.equal(await evaluate("[...document.querySelectorAll('p')].filter(p=>p.textContent==='Valid independent evidence identifiers and recommendation required.').length"),1);
 await clickText("Verify original case proof");await waitText("Original case proof verified.");
 await fill("compliance-evidence","EV/2026-01");
 await evaluate("(()=>{const s=document.querySelector('select[aria-label=\"Recommendation\"]');s.value='RECOMMEND';s.dispatchEvent(new Event('change'));return true})()");
 await clickText("Record recommendation");await waitText("RECOMMEND · maker-1");
 // HTTP 429 / 504 / 400 / 409 error categorization (Bug 1)
 await dedicatedMode("error-modes","Settlement liquidity");
 await waitText("Rate limited");await waitText("Upstream request timed out");await waitText("Request rejected by validation");await waitText("Conflict with existing record");
 await dedicatedMode("platform-only","Platform payment monitoring");
 await cmd("Emulation.setDeviceMetricsOverride",{width:360,height:800,deviceScaleFactor:1,mobile:true});
 assert.ok(await evaluate("document.documentElement.scrollWidth<=document.documentElement.clientWidth"));
 await cmd("Emulation.clearDeviceMetricsOverride");
 assert.equal(await evaluate("document.querySelectorAll('#review-transfer,#case-lookup').length"),0);
 assert.equal(await evaluate("localStorage.length+sessionStorage.length"),0);
 await fill("platform-payout",missing);
 await evaluate("document.getElementById('platform-payout').parentElement.querySelector('button').click()");
 await fill("platform-payout",receipt);
 await waitText("Platform access denied or scope mismatch.");
 assert.equal(await evaluate("document.querySelector('#content').childElementCount"),0);
 await dedicatedMode("platform-only","Platform payment monitoring");
 mode="denied";await clickText("Refresh data");await waitText("Authentication required or access denied");
 assert.equal(await evaluate("document.querySelector('#content').childElementCount"),0);
 assert.equal(await evaluate("document.querySelectorAll('#navigation button').length"),0);
 assert.ok(counts["/session"]>=5);
 console.log("PASS: real Chromium dashboard rendering, exact amounts, literal text, pagination, inquiry correlation, role refresh and fail-closed scope/session handling (test fixtures only)");
 }
}finally{
 ws?.close();
 if(chrome&&chrome.pid&&chrome.exitCode===null&&chrome.signalCode===null){
  const exited=once(chrome,"exit").catch(()=>{});
  chrome.kill("SIGTERM");await Promise.race([exited,sleep(1500)]);
  if(chrome.exitCode===null&&chrome.signalCode===null){chrome.kill("SIGKILL");await Promise.race([exited,sleep(1500)]);}
 }
 if(!real){server.closeAllConnections();server.close();}await rm(profile,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
