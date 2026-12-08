import {parseSession,command,correlate,meaning} from "./model.mjs";
const journey=document.getElementById("journey"),notice=document.getElementById("notice"),refresh=document.getElementById("refresh");
let session=null,busy=false,uncertain=null,epoch=0;
function el(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;}
function link(text,path){const a=el("a",text);a.href=path;a.className="action";return a;}
function panel(title){const p=el("article");p.append(el("h2",title));journey.append(p);return p;}
function button(p,label,fn){const b=el("button",label);b.type="button";b.disabled=busy;b.addEventListener("click",fn);p.append(b);return b;}
function details(p,fields){const d=el("dl");for(const [label,value] of fields)d.append(el("dt",label),el("dd",value));p.append(d);}
async function request(path,body,scope,action){
 const headers={Accept:"application/json"};
 if(body){headers["Content-Type"]="application/json";headers["X-IPN-Recipient-Intent"]=action;headers["X-IPN-Recipient-Scope"]=scope;}
 const r=await fetch(path,{method:body?"POST":"GET",headers,body:body?JSON.stringify(body):undefined,credentials:"same-origin",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(15000)});
 if(!r.ok||!r.headers.get("content-type")?.startsWith("application/json"))throw new Error("Institution response unavailable");
 const raw=await r.text();if(raw.length>131072)throw new Error("Response too large");
 return parseSession(JSON.parse(raw));
}
function render(){
 journey.replaceChildren();refresh.disabled=busy;
 if(!session)return;
 const s=session;
 if(uncertain){
  const p=panel("Check the original request");p.append(el("p","A submission may have been received. Do not repeat it. Refresh the original status or contact your institution."));details(p,[["Reference",uncertain.reference]]);return;
 }
 if(s.identity==="REQUIRED"){const p=panel("1. Verify your identity");p.append(el("p","Continue through your institution's approved identity verification service."),link("Verify identity","/recipient/verify-identity"));return;}
 panel("1. Identity verified").append(el("p","Your institution reports that identity verification is complete."));
 const d=s.discovery,p=panel("2. Find your payments");
 if(d.state==="READY"){button(p,"Find available payments",()=>submit("discover"));return;}
 details(p,[["Original discovery reference",d.requestId],["Status",d.state]]);
 if(d.state!=="COMPLETE"){p.append(el("p","Refresh status or contact your institution. No new discovery will be submitted here."));return;}
 if(!d.claims.length)p.append(el("p","No eligible claims were returned by this verified discovery."));
 for(const c of d.claims){
  const a=el("article");details(a,[["Amount","GHS "+c.amount],["Purpose",c.purpose.replaceAll("_"," ")],["Expiry",c.expiresAt],["Claim reference",c.claimId]]);
  if(!s.redemption&&s.selection?.claimId!==c.claimId)button(a,"Select this payment",()=>submit("select",c.claimId));
  if(s.selection?.claimId===c.claimId)a.append(el("p","Selected payment"));p.append(a);
 }
 if(d.more)p.append(el("p","More payments may be available. Ask your institution to obtain a new verified discovery page."));
 if(!s.selection)return;
 const dest=panel("3. Verify your receiving account");
 if(s.selection.ownership!=="VERIFIED"){dest.append(el("p","Your institution must confirm that you own the destination account."),link("Verify receiving account","/recipient/verify-destination"));return;}
 details(dest,[["Institution",s.selection.destination.institution],["Account",s.selection.destination.maskedAccount],["Ownership","Verified by your institution"]]);
 const r=s.redemption,end=panel("4. Claim and track payment");
 if(!r){end.append(el("p","Waiting for your institution to prepare the original redemption attempt. Refresh status."));return;}
 details(end,[["Original request",r.requestId],["Attempt",r.attemptId],["Status",meaning[r.state]],["Credit time",r.paidAt??"Not confirmed"]]);
 if(r.state==="READY"){
  const l=el("label"),check=el("input");check.type="checkbox";l.append(check,document.createTextNode(" I confirm this payment and the verified receiving account."));end.append(l);
  const b=button(end,"Submit claim",()=>{if(check.checked)submit("redeem");});b.disabled=true;
  check.addEventListener("change",()=>{b.disabled=busy||!check.checked;});
 }
}
async function load(){
 if(busy)return;busy=true;const token=++epoch;refresh.disabled=true;notice.textContent="Checking verified status…";
 try{
  const next=await request("/recipient/session");if(token!==epoch)return;
  if(uncertain){
   if(next.scope!==uncertain.scope)throw new Error("Session changed");
   const u=uncertain;
   if(u.action==="discover"&&next.discovery?.requestId===u.body.requestId&&next.discovery.state!=="READY")uncertain=null;
   if(u.action==="select"&&next.selection?.claimId===u.body.claimId)uncertain=null;
   if(u.action==="redeem"&&next.redemption?.requestId===u.body.requestId&&next.redemption.attemptId===u.body.attemptId&&next.redemption.claimId===u.body.claimId&&next.redemption.state!=="READY")uncertain=null;
  }
  session=next;notice.textContent="Institution status as of "+next.asOf;
 }catch{session=null;journey.replaceChildren();notice.textContent=uncertain?"Original request outcome unknown. Contact your institution with reference "+uncertain.reference+".":"Unable to establish your institution session. Return through your bank or mobile money service.";}
 finally{busy=false;render();}
}
async function submit(action,selected){
 if(busy||uncertain||!session)return;
 let body;try{body=command(session,action,selected);}catch{return;}
 const previous=session;busy=true;const token=++epoch;
 uncertain={action,body,scope:previous.scope,reference:body.requestId??body.claimId};render();notice.textContent="Submitting original request…";
 try{
  const next=await request("/recipient/"+action,body,previous.scope,action);if(token!==epoch)return;
  session=correlate(previous,next,action,body);uncertain=null;notice.textContent="Institution status as of "+next.asOf;
 }catch{notice.textContent="Outcome unknown. Do not submit again; refresh the original status.";}
 finally{busy=false;render();}
}
refresh.addEventListener("click",load);
window.addEventListener("pagehide",()=>{epoch++;session=null;journey.replaceChildren();});
window.addEventListener("pageshow",e=>{if(e.persisted){busy=false;load();}});
load();
