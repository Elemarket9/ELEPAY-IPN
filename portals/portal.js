import {VIEWS,SECTIONS,DEFAULT_REQUEST_TIMEOUT_MS,DEFAULT_LIMITS,sectionFields,inquirySpec,parseSession,parseSection,display,sameOriginPath,WORKFLOWS,filterRows,statesFor,reference,parseInquiry,ScopeError,recordDetails,evidenceReference,parseReviewResult,GOVERNANCE,parseGovernanceResult,REPORT_COLUMNS,parseReport,parseOnboardingResult,caseSubmission,parseCaseResult,parseCompliance,parseHandoff,parseTracking,parseDeveloperCheck,parseIntegrationEvidence,parseNetworkTelemetry,parseDurableTelemetry,parsePlatformStatus,fxRequest,parseFxRequestReceipt,claimSubmissionCommand,parseClaimSubmissionReceipt} from "./portal-model.mjs";
const $=id=>document.getElementById(id);
let session=null,view=null,epoch=0,aborter=null,pendingMutations=0,hiddenDuringMutation=false;
const panels=new Map();
class AccessError extends Error{}
class HttpError extends Error{constructor(status,category){super(category);this.status=status;this.category=category;}}
function errorHint(e){
 if(e instanceof HttpError)return e.category;
 if(e?.name==="TimeoutError")return "Upstream request timed out — verify status before retrying.";
 return "";
}
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;}
function notice(text){$("notice").textContent=text;}
let detail=null;
function closeDetail(){if(detail){const old=detail;detail=null;old.remove();}}
function reset(){closeDetail();panels.clear();$("cards").replaceChildren();$("content").replaceChildren();}
function invalidate(message){epoch++;aborter?.abort();session=null;view=null;hiddenDuringMutation=false;reset();$("navigation").replaceChildren();$("nav-empty").hidden=false;$("refresh").hidden=true;$("identity").textContent="Not connected";$("environment").textContent="";$("heading").textContent="Connect to IPN";$("description").textContent="Your authorized dashboards will appear after connection.";notice(message);}
async function readJson(url,signal,inquiry=null,intent="read-only-inquiry",mutating=false){
 if(url.origin!==location.origin)throw new Error("Cross-origin endpoint denied");
 const headers=inquiry?{"Accept":"application/json","Content-Type":["operator-governance","onboarding-proof","onboarding-case","onboarding-compliance","onboarding-tracking","developer-check","platform-status","platform-fx-request","claim-submit"].includes(intent)?"text/plain":"application/json","X-IPN-Portal-Intent":intent}:{"Accept":"application/json"};
 if(session)headers["X-IPN-Portal-Scope"]=session.identity.scope;
 const timeoutMs=session?.requestTimeoutMs??DEFAULT_REQUEST_TIMEOUT_MS;
 const replyLimit=session?.limits?.maxReplyBytes??DEFAULT_LIMITS.maxReplyBytes;
 const requestSignal=mutating?AbortSignal.timeout(timeoutMs):AbortSignal.any([signal,AbortSignal.timeout(timeoutMs)]);
 if(mutating)pendingMutations++;
 try{
  const r=await fetch(url,{method:inquiry?"POST":"GET",credentials:"same-origin",cache:"no-store",redirect:"error",headers,body:inquiry?(["operator-governance","onboarding-proof","onboarding-case","onboarding-compliance","onboarding-tracking","developer-check","platform-status","platform-fx-request","claim-submit"].includes(intent)?inquiry:JSON.stringify(inquiry)):undefined,signal:requestSignal});
  if(r.status===401||r.status===403)throw new AccessError("Access denied or session expired");
  if(r.status===429)throw new HttpError(429,"Rate limited — wait briefly before retrying.");
  if(r.status===504)throw new HttpError(504,"Upstream request timed out — verify status before retrying.");
  if(r.status===400)throw new HttpError(400,"Request rejected by validation — check the entered parameters.");
  if(r.status===409)throw new HttpError(409,"Conflict with existing record — check current status before taking another action.");
  if(r.status===502||r.status===503)throw new HttpError(r.status,"Upstream service temporarily unavailable.");
  if(!r.ok||!/^application\/json(?:\s*;|$)/i.test(r.headers.get("content-type")||"")||!r.body)throw new HttpError(r.status,"Data unavailable.");
  const reader=r.body.getReader();let size=0;const decoder=new TextDecoder("utf-8",{fatal:true});let text="";
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>replyLimit)throw new Error("Response too large");text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}
  finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
  return JSON.parse(text);
 }finally{
  if(mutating){
   pendingMutations--;
   if(pendingMutations===0&&hiddenDuringMutation&&document.visibilityState==="hidden"){
    hiddenDuringMutation=false;
    invalidate("Workspace hidden. Reconnect on return.");
   }
  }
 }
}
function card(label,value){const d=el("div",undefined,"card");d.append(el("small",label),el("strong",value));return d;}
function buildPanel(key){
 const spec=SECTIONS[key],p=el("article",undefined,"panel"),head=el("div",undefined,"panel-head"),body=el("div"),stamp=el("small","","muted");
 head.append(el("h2",spec.title),stamp);p.append(head,body);
 const state={p,body,stamp,busy:false,history:[]};panels.set(key,state);$("content").append(p);return state;
}
function populateAuthorizedField(input,id){
 if(!input||input.disabled)return false;
 input.value=id;input.dispatchEvent(new Event("input"));input.focus();input.scrollIntoView({block:"center"});return true;
}
function openDetail(key,item,data,trigger){
 closeDetail();
 const dialog=el("dialog",undefined,"record-detail");detail=dialog;
 const title=el("h2",SECTIONS[key].title+" — record details");title.id="record-title";dialog.setAttribute("aria-labelledby",title.id);
 const header=el("div",undefined,"panel-head"),close=el("button","Close","secondary");header.append(title,close);
 const list=el("dl",undefined,"evidence");for(const [name,value] of recordDetails(key,item,data.currency))list.append(el("dt",name),el("dd",value));
 dialog.append(header,el("p","Source timestamp: "+data.asOf,"muted"),list);
 const id=evidenceReference(key,item);
 if(id&&view==="participant"&&session.inquiries.finality){
  const lookup=el("button","Check settlement evidence","secondary");
  lookup.addEventListener("click",()=>{
   const input=$("inquiry-finality");if(!input)return;
   closeDetail();populateAuthorizedField(input,id);
  });dialog.append(lookup,el("p","Checking evidence is a separate read-only inquiry. A record or its status is not independent proof of settlement.","muted"));
 }
 if(id&&key==="risk"&&view==="participant"&&session.actions.review){
  const transfer=$("review-transfer");
  if(transfer&&!transfer.disabled){
   const review=el("button","Prepare sending-bank review","secondary");
   review.addEventListener("click",()=>{
    closeDetail();populateAuthorizedField(transfer,id);
   });
   dialog.append(review,el("p","Only the transfer reference is copied. An independently issued grant and explicit decision remain required.","muted"));
  }
 }
 if(view==="operator"&&session.actions.governance&&session.governanceOperations.includes("pause")&&["incidents","participants"].includes(key)){
  const participant=key==="incidents"?item.participant:item.id;
  const operation=$("gov-operation");
  if(typeof participant==="string"&&/^[A-Z0-9][A-Z0-9-]{0,31}$/.test(participant)&&operation&&!operation.disabled){
   const prepare=el("button","Prepare participant pause","secondary");
   prepare.addEventListener("click",()=>{
    if(operation.disabled)return;
    closeDetail();operation.value="pause";operation.dispatchEvent(new Event("change"));
    populateAuthorizedField($("gov-field-1"),participant);
   });
   dialog.append(prepare,el("p","This only prepares the selected participant. An incident ticket and explicit confirmation are required.","muted"));
  }
 }
 function dismiss(){if(detail!==dialog)return;closeDetail();if(trigger.isConnected)trigger.focus();}
 close.addEventListener("click",dismiss);dialog.addEventListener("cancel",event=>{event.preventDefault();dismiss();});
 document.body.append(dialog);dialog.showModal();close.focus();
}
function renderData(key,data,state){
 const spec=SECTIONS[key];state.body.replaceChildren();state.stamp.textContent="As of "+data.asOf+(data.period?" · Period "+data.period.from+" to "+data.period.to:"")+(data.observationNote?" · "+data.observationNote:"");
 if(spec.type==="metrics"){
  const grid=el("div",undefined,"cards");
  spec.fields.forEach(([field,label,type])=>grid.append(card(label,display(data.metrics[field],type,data.metrics.currency??data.currency??session?.settlementCurrency))));
  state.body.append(grid);return;
 }
 const toolbar=el("div",undefined,"table-tools"),search=el("input"),filter=el("select"),count=el("span","","muted"),results=el("div");
 search.type="search";search.maxLength=256;search.placeholder="Search this page";search.setAttribute("aria-label","Search "+spec.title);
 filter.setAttribute("aria-label","Filter "+spec.title);const all=el("option","All states");all.value="";filter.append(all);
 for(const value of statesFor(key,data.items)){const option=el("option",value);option.value=value;filter.append(option);}
 filter.hidden=filter.options.length===1;toolbar.append(search,filter,count);state.body.append(toolbar,results);
 function draw(){
  const items=filterRows(key,data.items,search.value,filter.value,data.currency);
  count.textContent=items.length+" of "+data.items.length+" records on this page";
  results.replaceChildren();
  if(!items.length){results.append(el("p",data.items.length?"No matching records on this page.":"No records returned.","muted"));return;}
  const scroll=el("div",undefined,"table-scroll"),table=el("table"),thead=el("thead"),tr=el("tr"),tbody=el("tbody");
  const fields=sectionFields(key,session?.settlementCurrency);
  fields.forEach(([,label])=>{const th=el("th",label);th.scope="col";tr.append(th);});const actions=el("th","Details");actions.scope="col";tr.append(actions);thead.append(tr);
  for(const item of items){
   const row=el("tr");fields.forEach(([field,,type])=>row.append(el("td",display(item[field],type,item.currency??data.currency))));
   const cell=el("td"),button=el("button","View record","secondary");
   button.setAttribute("aria-label","View record in "+spec.title);button.addEventListener("click",()=>openDetail(key,item,data,button));cell.append(button);row.append(cell);tbody.append(row);
  }
  table.append(thead,tbody);scroll.append(table);results.append(scroll);
 }
 search.addEventListener("input",draw);filter.addEventListener("change",draw);draw();
 const paging=el("div",undefined,"table-tools");
 if(state.history.length){const previous=el("button","Previous page","secondary");previous.addEventListener("click",()=>{
   if(state.busy)return;const target=state.history.pop();loadSection(key,state,target,epoch,aborter.signal);
 });paging.append(previous);}
 if(data.next!==null){const next=el("button","Next page","secondary");next.addEventListener("click",()=>{
   if(state.busy)return;state.history.push(state.cursor);loadSection(key,state,data.next,epoch,aborter.signal);
 });paging.append(next);}
 if(paging.childElementCount)state.body.append(paging);
}
async function loadSection(key,state,cursor,token,signal){
 if(state.busy||token!==epoch)return;
 closeDetail();state.busy=true;state.cursor=cursor;state.stamp.textContent="";state.body.replaceChildren(el("p","Loading…","muted"));
 try{
  const path=session.endpoints[view]?.[key];
  if(!path){state.body.replaceChildren(el("p","Not available through this session's authorized interface.","muted"));return;}
  const url=sameOriginPath(path,location.href);if(cursor!=="0")url.searchParams.set("cursor",cursor);
  const payload=await readJson(url,signal);if(token!==epoch)return;
  const data=parseSection(key,payload,session.identity.scope,cursor,session);renderData(key,data,state);
 }catch(e){if(token!==epoch||signal.aborted)return;if(e instanceof AccessError||e instanceof ScopeError){invalidate("Session expired, access denied or scope mismatch. Reconnect to continue.");return;}
 const hint=errorHint(e);
 state.body.replaceChildren(el("p",(hint?"Unable to retrieve data ("+hint+")":"Unable to retrieve data.")+" No cached or assumed values are displayed.","muted"));
 const retry=el("button","Retry","secondary");retry.addEventListener("click",()=>loadSection(key,state,cursor,epoch,aborter.signal));state.body.append(retry);
 }finally{state.busy=false;}
}
function buildClaimSubmission(token,signal){
 if(!session.actions.claimSubmit)return;
 const p=el("article",undefined,"panel");p.append(el("h2","Submit independently verified claim evidence"),el("p","Use only a request prepared and authorized by your institution's approved identity, ownership or customer-credit system. This screen accepts no "+session.identitySchemeLabel+", account number or proof material.","muted"));
 const action=el("select"),id=el("input"),confirm=el("input"),submit=el("button","Submit authorized claim request","secondary"),resetBtn=el("button","New request","secondary"),result=el("div");
 resetBtn.hidden=true;
 action.id="claim-action";id.id="claim-request";id.maxLength=36;id.autocomplete="off";id.spellcheck=false;
 for(const [value,label] of [["","Select operation"],["lookup","Discover available claims"],["redeem","Authorize redemption"],["credit","Submit committed customer credit or non-credit closure"]]){const option=el("option",label);option.value=value;action.append(option);}
 for(const [input,title] of [[action,"Claim operation"],[id,"Original authorized request UUID"]]){const label=el("label",title);label.htmlFor=input.id;p.append(label,input);}
 confirm.type="checkbox";confirm.id="claim-submit-confirm";
 const label=el("label","I confirm that the independent institution evidence request is authorized for this operation.");label.htmlFor=confirm.id;
 const row=el("div",undefined,"table-tools");row.append(confirm,label,submit,resetBtn);p.append(row,result);result.setAttribute("role","status");
 for(const input of [action,id]){const clear=()=>{confirm.checked=false;result.replaceChildren();};input.addEventListener("input",clear);input.addEventListener("change",clear);}
 resetBtn.addEventListener("click",()=>{
  action.value="";id.value="";confirm.checked=false;result.replaceChildren();
  submit.disabled=false;action.disabled=false;id.disabled=false;confirm.disabled=false;resetBtn.hidden=true;action.focus();
 });
 submit.addEventListener("click",async()=>{
  if(token!==epoch||submit.disabled)return;
  const kind=action.value,request=id.value.trim();let command;
  try{command=claimSubmissionCommand(kind,request);}catch{result.textContent="Select an operation and enter the original canonical request UUID.";return;}
  if(!confirm.checked){result.textContent="Confirm independent institution authorization before submitting.";return;}
  submit.disabled=true;action.disabled=true;id.disabled=true;confirm.disabled=true;resetBtn.hidden=true;
  result.textContent="Submitting original request "+request+" — awaiting authenticated receipt.";
  function offerInquiry(){if(!session.inquiries.claimResult)return;const jump=el("button","Check original claim request result","secondary");jump.addEventListener("click",()=>populateAuthorizedField($("inquiry-claimResult"),request));result.append(jump);}
  try{
   const raw=await readJson(sameOriginPath(session.actions.claimSubmit,location.href),signal,command,"claim-submit",true);
   if(token!==epoch)return;
   const state=parseClaimSubmissionReceipt(raw,session.identity.scope,kind,request);
   result.textContent=(state==="QUEUED"?"Request queued for independent verification; not paid.":"Outcome unknown; do not resubmit.")+" Original request: "+request;offerInquiry();
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Claim submission access denied or scope mismatch. Reconcile the original request.");return;}
   const hint=errorHint(e);
   result.textContent="Outcome unknown"+(hint?" ("+hint+")":"")+". Check the original request "+request+" before taking another action.";offerInquiry();
  }finally{if(token===epoch)resetBtn.hidden=false;}
 });
 $("content").append(p);
}
function buildReview(token,signal){
 if(!session.actions.review)return;
 const panel=el("article",undefined,"panel");panel.append(el("h2","Sending-bank fraud decision"),el("p","Use only an independently authorized bank review grant. Approval requires actual customer confirmation and the original payment digest. A queued review is not settlement.","muted"));
 const transfer=el("input"),grant=el("input"),decision=el("select"),confirm=el("input"),submit=el("button","Submit authorized review","secondary"),resetBtn=el("button","New request","secondary"),result=el("p");
 resetBtn.hidden=true;
 for(const [input,id,label] of [[transfer,"review-transfer","Transfer UUID"],[grant,"review-grant","Independent grant UUID"]]){
  input.id=id;input.type="text";input.maxLength=36;input.autocomplete="off";input.spellcheck=false;
  const l=el("label",label);l.htmlFor=id;const row=el("div",undefined,"table-tools");row.append(l,input);panel.append(row);
 }
 for(const [value,label] of [["","Select decision"],["APPROVE","Approve"],["DENY","Deny"]]){const o=el("option",label);o.value=value;decision.append(o);}
 decision.setAttribute("aria-label","Bank review decision");confirm.type="checkbox";confirm.id="review-confirm";
 transfer.addEventListener("input",()=>{
  grant.value="";decision.value="";confirm.checked=false;result.textContent="";
 });
 grant.addEventListener("input",()=>{confirm.checked=false;result.textContent="";});
 decision.addEventListener("change",()=>{confirm.checked=false;result.textContent="";});
 const label=el("label","I have checked this transfer and its independently issued review grant.");label.htmlFor=confirm.id;
 const row=el("div",undefined,"table-tools");row.append(decision,confirm,label,submit,resetBtn);panel.append(row,result);result.setAttribute("role","status");
 resetBtn.addEventListener("click",()=>{
  transfer.value="";grant.value="";decision.value="";confirm.checked=false;result.replaceChildren();
  submit.disabled=false;transfer.disabled=false;grant.disabled=false;decision.disabled=false;confirm.disabled=false;resetBtn.hidden=true;transfer.focus();
 });
 submit.addEventListener("click",async()=>{
  if(token!==epoch||submit.disabled)return;
  let transferId,grantId;try{transferId=reference(transfer.value.trim());grantId=reference(grant.value.trim());}catch{result.textContent="Enter canonical UUIDs.";return;}
  if(!["APPROVE","DENY"].includes(decision.value)||!confirm.checked){result.textContent="Select a decision and confirm the independent grant.";return;}
  const choice=decision.value;
  submit.disabled=true;transfer.disabled=true;grant.disabled=true;decision.disabled=true;confirm.disabled=true;resetBtn.hidden=true;
  result.textContent="Submitting one authorized review. Keep original request reference: "+grantId;
  try{
   const raw=await readJson(sameOriginPath(session.actions.review,location.href),signal,{transferId,decision:choice,grantId},"bank-review",true);
   if(token!==epoch)return;
   const state=parseReviewResult(raw,session.identity.scope,transferId,grantId);
   result.textContent=(state==="QUEUED"?"Review queued; not settlement.":"Outcome unknown; do not resubmit.")+" Original request reference: "+grantId+". Check fraud review receipt.";offerReceipt(grantId);
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Review access denied or scope mismatch. Use the original grant reference to reconcile.");return;}
   const hint=errorHint(e);
   result.textContent="No verified outcome"+(hint?" ("+hint+")":"")+". Do not resubmit. Check fraud review receipt with original request reference: "+grantId;offerReceipt(grantId);
  }finally{if(token===epoch)resetBtn.hidden=false;}
 });
 function offerReceipt(grantId){
  if(!session.inquiries.review)return;
  const jump=el("button","Open original review receipt inquiry","secondary");
  jump.addEventListener("click",()=>populateAuthorizedField($("inquiry-review"),grantId));result.append(document.createTextNode(" "),jump);
 }
 panel.append(el("p","A review grant is single-use. Never issue another grant to resolve an ambiguous request.","muted"));$("content").append(panel);
}
function buildGovernance(token,signal){
 if(!session.actions.governance||!session.governanceOperations.length)return;
 const panel=el("article",undefined,"panel");panel.append(el("h2","Administrative control centre"),el("p","Actions use your individually assigned governance role. Pause is not revocation; resume and recovery require independent maker and checker decisions. Never repeat an uncertain action.","muted"));
 const select=el("select"),inputs=[el("input"),el("input"),el("input")],labels=inputs.map(()=>el("label")),rows=inputs.map((input,i)=>{
  input.id="gov-field-"+i;input.maxLength=128;input.autocomplete="off";input.spellcheck=false;labels[i].htmlFor=input.id;
  const row=el("div",undefined,"table-tools");row.append(labels[i],input);return row;
 });
 select.id="gov-operation";select.setAttribute("aria-label","Governance operation");
 for(const op of session.governanceOperations){const o=el("option",GOVERNANCE[op][0]);o.value=op;select.append(o);}
 const confirmation=el("input");confirmation.id="gov-confirm";confirmation.maxLength=160;confirmation.autocomplete="off";
 const confirmLabel=el("label");confirmLabel.htmlFor=confirmation.id;
 const confirmRow=el("div",undefined,"table-tools");confirmRow.append(confirmLabel,confirmation);
 const button=el("button","Execute selected operation","secondary"),status=el("div"),output=el("div",undefined,"governance-result");
 status.setAttribute("role","status");status.setAttribute("aria-live","polite");
 const toolbar=el("div",undefined,"table-tools");toolbar.append(select);panel.append(toolbar,...rows,confirmRow,button,status,output);
 function update(){
  const spec=GOVERNANCE[select.value];inputs.forEach((input,i)=>{input.value="";rows[i].hidden=!spec[i+1];labels[i].textContent=spec[i+1]||"";});
  confirmation.value="";confirmRow.hidden=!spec[4];updateConfirmationLabel();
  button.disabled=false;status.textContent="";output.replaceChildren();
 }
 function confirmationPhrase(){
  return select.value==="pause"?(inputs[1].value.trim()==="*"?"pause ALL PARTICIPANTS":"pause "+inputs[1].value.trim()):select.value;
 }
 function updateConfirmationLabel(){confirmLabel.textContent="Type "+confirmationPhrase()+" to confirm";}
 inputs.forEach(input=>input.addEventListener("input",()=>{confirmation.value="";updateConfirmationLabel();button.disabled=false;}));
 confirmation.addEventListener("input",()=>{button.disabled=false;});
 select.addEventListener("change",update);update();
 button.addEventListener("click",async()=>{
  if(token!==epoch||button.disabled)return;
  const op=select.value,spec=GOVERNANCE[op],values=inputs.map((input,i)=>spec[i+1]?input.value.trim():"");
  if(values.some((value,i)=>spec[i+1]&&!value)||values.some(value=>!/^[A-Za-z0-9.*_:@-]{0,128}$/.test(value))){status.textContent="Complete the required fields with valid identifiers.";output.replaceChildren();return;}
  if(op==="pause"&&values[1]!=="*"&&!/^[A-Z0-9][A-Z0-9-]{0,31}$/.test(values[1])){status.textContent="Enter a valid participant ID or explicit global scope (*).";output.replaceChildren();return;}
  if(op==="propose-fee"&&!/^(scheme_fee_fixed_ghs|scheme_fee_basis_points|scheme_fee_cap_ghs):[0-9]{1,8}(\.[0-9]{1,4})?$/.test(values[1])){status.textContent="Enter a valid fee setting as KEY:VALUE (for example scheme_fee_fixed_ghs:0.50).";output.replaceChildren();return;}
  if(spec[4]&&confirmation.value!==confirmationPhrase()){status.textContent="Type the exact confirmation phrase.";output.replaceChildren();return;}
  const id=crypto.randomUUID();
  button.disabled=true;select.disabled=true;inputs.forEach(i=>i.disabled=true);confirmation.disabled=true;
  status.textContent="Request "+id+" — waiting for verified result.";output.replaceChildren();
  try{
   const raw=await readJson(sameOriginPath(session.actions.governance,location.href),signal,[op,id,...values].join("|"),"operator-governance",Boolean(spec[4]));
   if(token!==epoch)return;
   const response=parseGovernanceResult(raw,session.identity.scope,op,id,session);
   if(response.state==="READ"&&Object.hasOwn(REPORT_COLUMNS,op)){
    const report=parseReport(response.output,op,session),table=el("table"),head=el("thead"),hr=el("tr"),body=el("tbody");
    for(const c of report.columns)hr.append(el("th",c.replaceAll("_"," ")));head.append(hr);table.append(head);
    for(const row of report.rows){const tr=el("tr");for(const v of row)tr.append(el("td",v===null?"Unavailable":v));body.append(tr);}
    table.append(body);const wrap=el("div",undefined,"table-wrap");wrap.append(table);
    status.textContent="Request "+id+" — "+response.state+" · "+report.rows.length+" rows · Source timestamp: "+report.asOf;
    output.replaceChildren(el("p","Source timestamp: "+report.asOf),wrap);
    if(!report.rows.length)output.append(el("p","No rows for this period; not a declaration of zero activity."));
   }else{
    status.textContent="Request "+id+" — "+response.state;
    output.replaceChildren(el("pre",response.output));
   }
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Governance access denied or scope mismatch; reconcile the original request.");return;}
   const hint=errorHint(e);
   status.textContent="Request "+id+" — outcome unknown"+(hint?" ("+hint+")":"")+". Reconcile before repeating.";output.replaceChildren();
  }finally{if(token===epoch){select.disabled=false;inputs.forEach(i=>i.disabled=false);confirmation.disabled=false;if(!spec[4])button.disabled=false;}}
 });
 $("content").append(panel);
}
function buildInquiries(token,signal){
 const entries=Object.entries(session.inquiries);
 if(!entries.length)return;
 const p=el("article",undefined,"panel");p.append(el("h2","Transaction and settlement inquiries"));
 for(const [kind,path] of entries){
  const spec=inquirySpec(kind,session.identitySchemeLabel),section=el("section",undefined,"inquiry"),label=el("label",spec.title),input=el("input"),button=el("button","Check reference","secondary"),status=el("div"),output=el("div");
  input.id="inquiry-"+kind;label.htmlFor=input.id;input.type="text";input.autocomplete="off";input.spellcheck=false;input.maxLength=36;input.placeholder="Original UUID";
  status.setAttribute("role","status");status.setAttribute("aria-live","polite");
  const tools=el("div",undefined,"table-tools");tools.append(input,button);section.append(label,el("p",spec.description,"muted"),tools,status,output);p.append(section);
  let attempt=0;
  input.addEventListener("input",()=>{attempt++;button.disabled=false;status.replaceChildren();output.replaceChildren();});
  async function lookup(){
   if(token!==epoch||button.disabled)return;
   const run=++attempt;status.replaceChildren();output.replaceChildren();
   let id;
   try{id=reference(input.value.trim());}catch{status.textContent="Enter the original canonical UUID.";return;}
   button.disabled=true;status.textContent="Retrieving authorized evidence…";
   try{
    const url=sameOriginPath(path,location.href);
    // POST read-only inquiry keeps identifiers out of browser history and URL access logs.
    const raw=await readJson(url,signal,{kind,reference:id});if(token!==epoch)return;
    const data=parseInquiry(kind,raw,session.identity.scope,id,session);if(run!==attempt)return;
    status.replaceChildren(el("p","Source timestamp: "+data.asOf,"muted"));
    if(data.outcome==="absent")status.append(el("p","No matching evidence returned. The financial outcome is not established."));
    else{const list=el("dl",undefined,"evidence");for(const [name,value] of data.fields)list.append(el("dt",name),el("dd",value));output.append(list);}
    if(kind==="claimResult"&&Array.isArray(data.claims)){
     if(!data.claims.length)output.append(el("p","No claims were returned by this verified discovery request."));
     else{
      const table=el("table"),head=el("thead"),header=el("tr"),body=el("tbody"),wrap=el("div",undefined,"table-wrap");
      for(const label of ["Claim reference","Platform","Amount","Purpose","Expiry"]){const th=el("th",label);th.scope="col";header.append(th);}
      head.append(header);
      for(const fields of data.claims){const row=el("tr");for(const value of fields)row.append(el("td",value));body.append(row);}
      table.append(head,body);wrap.append(table);output.append(wrap);
     }
    }
    if(kind==="claimResult"&&data.attempt&&session.inquiries.claimStatus){
     const jump=el("button","Check redemption attempt status","secondary");
     jump.addEventListener("click",()=>populateAuthorizedField($("inquiry-claimStatus"),data.attempt));output.append(jump);
    }
    if(kind==="claimStatus"&&data.outcome==="found"&&session.inquiries.claimLocalDispatch&&data.fields.some(([l,v])=>l==="Route"&&v==="LOCAL")){
     const jump=el("button","Inspect local dispatch evidence","secondary");
     jump.addEventListener("click",()=>populateAuthorizedField($("inquiry-claimLocalDispatch"),id));output.append(jump);
    }
    if(kind==="claimLocalDispatch"&&data.attempt&&session.inquiries.claimStatus){
     const jump=el("button","Check current redemption status","secondary");
     jump.addEventListener("click",()=>populateAuthorizedField($("inquiry-claimStatus"),data.attempt));output.append(jump);
    }
    output.append(el("p","This view does not independently verify settlement or authorize a payment.","muted"));
   }catch(e){
    if(token!==epoch||signal.aborted)return;
    if(e instanceof AccessError||e instanceof ScopeError){invalidate("Session expired, access denied or scope mismatch. Reconnect to continue.");return;}
    const hint=errorHint(e);
    if(run===attempt){status.textContent=(hint?"Inquiry unavailable ("+hint+")":"Inquiry unavailable.")+" No financial conclusion can be drawn.";output.replaceChildren();}
   }finally{if(run===attempt)button.disabled=false;}
  }
  button.addEventListener("click",lookup);input.addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();lookup();}});
 }
 $("content").append(p);
}
function buildCases(token,signal){
 if(!session.actions.onboardingCase)return;
 const readOnly=session.registrarRole!==null&&session.registrarRole!=="onboarding.verify";
 const p=el("article",undefined,"panel");
 p.append(el("h2","Institutional application intake"),el("p","Record corporate identifiers only. No personal documents, bank account data or signing keys. Intake is not admission.","muted"));
 const participant=el("input"),category=el("select"),registration=el("input"),lookup=el("input"),submit=el("button","Record application","secondary"),find=el("button","Find recorded case","secondary"),result=el("div");
 for(const [input,id,label,max] of [[participant,"case-participant","Proposed participant ID",64],[category,"case-category","Institution type",0],[registration,"case-registration","Corporate registration reference",100],[lookup,"case-lookup","Original case UUID",36]]){
  input.id=id;if(max){input.maxLength=max;input.autocomplete="off";input.spellcheck=false;}
  const l=el("label",label);l.htmlFor=id;
  if(input===lookup){p.append(submit,el("h3","Case lookup"),l,input,find);}else p.append(l,input);
 }
 for(const [value,label] of [["","Choose institution type"],...session.taxonomies.institutionTypes.map(t=>[t.code,t.label])]){const o=el("option",label);o.value=value;category.append(o);}
 if(readOnly){for(const x of [participant,category,registration,submit]){x.disabled=true;} }
 result.setAttribute("role","status");p.append(result);
 let busy=false,submitted=readOnly;
 async function sendCase(create){
  if(busy||token!==epoch||(create&&submitted))return;
  let id,command;
  try{
   id=create?crypto.randomUUID():reference(lookup.value.trim());
   command=create?caseSubmission(id,participant.value.trim(),category.value,registration.value.trim(),session):"lookup|"+id;
  }catch{result.textContent="Complete the corporate identifiers or enter the original canonical case UUID.";return;}
  busy=true;submit.disabled=true;find.disabled=true;lookup.disabled=true;participant.disabled=true;category.disabled=true;registration.disabled=true;
  if(create){submitted=true;lookup.value=id;}
  result.textContent="Case "+id+" — checking durable intake receipt. Keep this reference.";
  try{
   const raw=await readJson(sameOriginPath(session.actions.onboardingCase,location.href),signal,command,"onboarding-case",create);
   if(token!==epoch)return;
   const fields=parseCaseResult(raw,session.identity.scope,id,create?command:null,session);
   const list=el("dl",undefined,"evidence");for(const [name,value] of fields)list.append(el("dt",name),el("dd",value));
   result.replaceChildren(list,el("p","Independent compliance review must take place in the authorized case system. This record cannot activate a participant.","muted"));
   for(const [action,field,title] of [["onboardingCompliance","compliance-case","Open case compliance review"],["onboardingTracking","tracking-case","Open provisioning tracking"]]){
    if(session.actions[action]){
     const jump=el("button",title,"secondary");
     jump.addEventListener("click",()=>populateAuthorizedField($(field),id));result.append(jump);
    }
   }
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Registrar access denied or scope mismatch. Reconcile case "+id+" independently.");return;}
   const hint=errorHint(e);
   result.textContent="Case "+id+" — receipt unavailable"+(hint?" ("+hint+")":"")+". Look up the same reference; do not create a replacement for an uncertain submission.";
  }finally{
   if(token===epoch){busy=false;find.disabled=false;lookup.disabled=false;if(!submitted){submit.disabled=false;participant.disabled=false;category.disabled=false;registration.disabled=false;}}
  }
 }
 submit.addEventListener("click",()=>sendCase(true));find.addEventListener("click",()=>sendCase(false));$("content").append(p);
}
function buildCompliance(token,signal){
 if(!session.actions.onboardingCompliance)return;
 const p=el("article",undefined,"panel"),id=el("input"),lookup=el("button","Load case review","secondary"),result=el("div"),controls=el("div");
 p.append(el("h2","Independent compliance review"),el("p","Positive reviews re-verify the independently mounted original case proof. External eligibility and TLS ownership still require independent checks. Concurrence is not scheme approval, attestation or activation.","muted"));
 id.id="compliance-case";id.maxLength=36;id.autocomplete="off";const label=el("label","Original case UUID");label.htmlFor=id.id;
 result.setAttribute("role","status");p.append(label,id,lookup,result,controls);$("content").append(p);
 let busy=false,loaded=null;
 function render(data,ref){
  loaded={data,ref};result.replaceChildren();controls.replaceChildren();
  const dl=el("dl",undefined,"evidence");dl.append(el("dt","Case SHA-256"),el("dd",data.caseDigest));
  for(const [name,e] of [["Maker recommendation",data.maker],["Checker decision",data.checker]]){
   dl.append(el("dt",name),el("dd",e?e.decision+" · "+e.staff+" · "+e.recordedAt:"Not recorded"));
   if(e)for(const [l,v] of [["Record digest",e.digest],["Credential request digest",e.proofDigest],["External evidence reference",e.evidence]])dl.append(el("dt",l),el("dd",v));
  }
  result.append(dl);
  const proofResult=el("div");proofResult.setAttribute("role","status");
  const proofCheck=el("button","Verify original case proof","secondary");
  controls.append(proofCheck,proofResult);
  proofCheck.addEventListener("click",()=>inspectProof(ref,false,proofResult));
  if(data.maker?.decision==="RECOMMEND"&&data.checker?.decision==="CONCUR"){
   const handoff=el("button","Check attestation handoff","secondary");
   controls.append(handoff);handoff.addEventListener("click",()=>inspectProof(ref,true,proofResult));
  }
  if(session.registrarRole==="onboarding.maker"&&!data.maker){
   const proof=el("input"),evidence=el("input"),choice=el("select"),button=el("button","Record recommendation","secondary"),validation=el("p","","muted");
   validation.setAttribute("role","status");
   for(const [input,k,l,max] of [[proof,"compliance-proof","Verified case request SHA-256 (use proof check)",64],[evidence,"compliance-evidence","External eligibility evidence reference",128]]){
    input.id=k;input.maxLength=max;input.autocomplete="off";const lab=el("label",l);lab.htmlFor=k;controls.append(lab,input);
   }
   for(const v of ["","RECOMMEND","DECLINE"]){const o=el("option",v||"Select recommendation");o.value=v;choice.append(o);}
   choice.setAttribute("aria-label","Recommendation");controls.append(choice,button,validation);
   const clearValidation=()=>{validation.textContent="";};
   proof.addEventListener("input",clearValidation);evidence.addEventListener("input",clearValidation);choice.addEventListener("change",clearValidation);
   button.addEventListener("click",()=>{if(!/^[a-f0-9]{64}$/.test(proof.value)||!/^[A-Za-z0-9._/-]{1,128}$/.test(evidence.value)||!choice.value){validation.textContent="Valid independent evidence identifiers and recommendation required.";return;}
    validation.textContent="";
    request(["propose",ref,data.caseDigest,proof.value,evidence.value,choice.value].join("|"),ref,true);
   });
  }
  if(session.registrarRole==="onboarding.checker"&&data.maker&&!data.checker){
   const choice=el("select"),button=el("button","Record independent decision","secondary"),validation=el("p","","muted");
   validation.setAttribute("role","status");
   for(const v of ["","CONCUR","RETURN"]){const o=el("option",v||"Select decision");o.value=v;choice.append(o);}
   choice.setAttribute("aria-label","Checker decision");controls.append(choice,button,validation);
   choice.addEventListener("change",()=>{validation.textContent="";});
   button.addEventListener("click",()=>{if(!choice.value){validation.textContent="Select an independent checker decision.";return;}
    validation.textContent="";
    request(["decide",ref,data.maker.digest,choice.value].join("|"),ref,true);
   });
  }
 }
 async function inspectProof(ref,reviewed,target){
  if(busy||token!==epoch||loaded?.ref!==ref)return;
  busy=true;id.disabled=true;lookup.disabled=true;
  target.textContent="Re-verifying original artifacts…";
  try{
   const raw=await readJson(sameOriginPath(session.actions.onboardingCompliance,location.href),signal,(reviewed?"handoff|":"proof|")+ref,"onboarding-compliance");
   if(token!==epoch||loaded?.ref!==ref)return;
   const proof=parseHandoff(raw,session.identity.scope,ref,reviewed);
   if(reviewed&&(proof.digest!==loaded.data.maker?.proofDigest||proof.digest!==loaded.data.checker?.proofDigest))throw new Error("Review correlation mismatch");
   const dl=el("dl",undefined,"evidence");for(const [l,v] of proof.fields)dl.append(el("dt",l),el("dd",v));
   target.replaceChildren(el("p",reviewed?"Original proof matches the positive independent review. Not an attestation or authorization grant.":"Original case proof verified."),dl);
   const input=$("compliance-proof");if(!reviewed&&input)input.value=proof.digest;
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Handoff access denied or scope mismatch.");return;}
   const hint=errorHint(e);
   target.textContent="Original proof or review unavailable, invalid or expired"+(hint?" ("+hint+")":"")+". No attestation handoff established.";
   const input=$("compliance-proof");if(input)input.value="";
  }finally{if(token===epoch){busy=false;id.disabled=false;lookup.disabled=false;}}
 }
 async function request(command,ref,write=false){
  if(token!==epoch||busy||(write&&loaded?.ref!==ref))return;
  busy=true;id.disabled=true;lookup.disabled=true;controls.replaceChildren();result.textContent="Retrieving review record for "+ref;
  try{
   const raw=await readJson(sameOriginPath(session.actions.onboardingCompliance,location.href),signal,command,"onboarding-compliance",write);
   if(token!==epoch)return;render(parseCompliance(raw,session.identity.scope,ref),ref);
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Compliance access denied or scope mismatch.");return;}
   const hint=errorHint(e);
   loaded=null;result.textContent="Review outcome unavailable"+(hint?" ("+hint+")":"")+". Look up the original case before taking another action.";
  }finally{if(token===epoch){busy=false;id.disabled=false;lookup.disabled=false;}}
 }
 id.addEventListener("input",()=>{loaded=null;controls.replaceChildren();result.replaceChildren();});
 lookup.addEventListener("click",()=>{try{const ref=reference(id.value.trim());request("lookup|"+ref,ref);}catch{result.textContent="Enter a canonical case UUID.";}});
}
function buildTracking(token,signal){
 if(!session.actions.onboardingTracking)return;
 const p=el("article",undefined,"panel"),input=el("input"),button=el("button","Retrieve independent evidence","secondary"),output=el("div");
 input.id="tracking-case";input.maxLength=36;input.autocomplete="off";
 const label=el("label","Original case UUID");label.htmlFor=input.id;
 p.append(el("h2","Provisioning and credential tracking"),el("p","Credential attestation and reported registry lifecycle are separate observations. Neither proves current TLS enrollment, key revocation status, routability or payment readiness.","muted"),label,input,button,output);
 output.setAttribute("role","status");$("content").append(p);
 let generation=0;
 input.addEventListener("input",()=>{generation++;button.disabled=false;output.replaceChildren();});
 button.addEventListener("click",async()=>{
  if(token!==epoch||button.disabled)return;
  let ref;try{ref=reference(input.value.trim());}catch{output.textContent="Enter a canonical case UUID.";return;}
  const run=++generation;button.disabled=true;output.replaceChildren();
  try{
   for(const [kind,title] of [["attestation","Scheme credential attestation"],["lifecycle","Signed registry observation"]]){
    if(token!==epoch||run!==generation)return;
    const section=el("section",undefined,"inquiry"),result=el("div","Retrieving evidence…");section.append(el("h3",title),result);output.append(section);
    try{
     const raw=await readJson(sameOriginPath(session.actions.onboardingTracking,location.href),signal,kind+"|"+ref,"onboarding-tracking");
     if(token!==epoch)return;
     const fields=parseTracking(raw,session.identity.scope,ref,kind);if(run!==generation)return;
     const dl=el("dl",undefined,"evidence");
     for(const [l,v] of fields)dl.append(el("dt",l),el("dd",v));
     result.replaceChildren(dl);
    }catch(e){
     if(token!==epoch||signal.aborted)return;
     if(e instanceof AccessError||e instanceof ScopeError){invalidate("Tracking access denied or scope mismatch.");return;}
     const hint=errorHint(e);
     if(run===generation)result.textContent="Evidence missing, invalid or stale"+(hint?" ("+hint+")":"")+". Status not established.";
    }
   }
  }finally{if(token===epoch&&run===generation)button.disabled=false;}
 });
}
function buildOnboarding(token,signal){
 if(!session.actions.onboarding)return;
 const panel=el("article",undefined,"panel");
 panel.append(el("h2","Verify institutional credential package"),el("p","Use only the public signed request generated by the institution's onboarding command. The challenge must already be in the registrar's independently controlled records. Never upload private keys or HSM credentials.","muted"));
 const id=el("input"),file=el("input"),button=el("button","Verify proof of possession","secondary"),result=el("div");
 id.id="onboarding-id";id.maxLength=36;id.autocomplete="off";id.spellcheck=false;
 file.id="onboarding-file";file.type="file";
 const idLabel=el("label","Original challenge UUID"),fileLabel=el("label","Signed public request file");idLabel.htmlFor=id.id;fileLabel.htmlFor=file.id;
 result.setAttribute("role","status");panel.append(idLabel,id,fileLabel,file,button,result);
 let generation=0;
 const clear=()=>{generation++;result.replaceChildren();button.disabled=false;};
 id.addEventListener("input",clear);file.addEventListener("change",clear);
 button.addEventListener("click",async()=>{
  if(token!==epoch||button.disabled)return;
  let challenge;try{challenge=reference(id.value.trim());}catch{result.textContent="Enter the original canonical challenge UUID.";return;}
  const upload=file.files?.[0];
  const maxUpload=session.limits.maxUploadBytes;
  const maxLabel=maxUpload%1024===0?(maxUpload/1024)+" KiB":maxUpload+" bytes";
  if(!upload||upload.size<1||upload.size>maxUpload){result.textContent="Select a signed request no larger than "+maxLabel+".";return;}
  const run=++generation;button.disabled=true;result.textContent="Verifying both signatures against registrar records…";
  try{
   const bytes=new Uint8Array(await upload.arrayBuffer());
   if(bytes.length!==upload.size||bytes.some(b=>b===0||b>127))throw new Error("Invalid ASCII proof");
   const proof=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
   const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
   if(token!==epoch||run!==generation||signal.aborted)return;
   const raw=await readJson(sameOriginPath(session.actions.onboarding,location.href),signal,challenge+"\n"+proof,"onboarding-proof");
   if(token!==epoch)return;
   const fields=parseOnboardingResult(raw,session.identity.scope,challenge,digest);
   if(run!==generation)return;
   const list=el("dl",undefined,"evidence");for(const [name,value] of fields)list.append(el("dt",name),el("dd",value));
   result.replaceChildren(el("p","Both signatures verified against the original challenge."),list,el("p","Proof only. TLS certificate ownership, institutional eligibility, independent approval, attestation and activation remain separate.","muted"));
  }catch(e){
   if(token!==epoch||signal.aborted)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Registrar access denied or scope mismatch.");return;}
   const hint=errorHint(e);
   if(run===generation)result.textContent="Verification unavailable or proof invalid"+(hint?" ("+hint+")":"")+". No onboarding decision has been made.";
  }finally{if(token===epoch&&run===generation){file.value="";button.disabled=false;}}
 });
 $("content").append(panel);
}
function buildDeveloper(token,signal){
 if(!session.actions.developerCheck)return;
 const p=el("article",undefined,"panel");
 p.append(el("h2","Native integration contract"),el("p","The catalogue below is generated from the Java participant client's supported operations. It is not an inventory of every gateway feature. Native operations require TLS 1.3 mutual authentication and both ML-DSA-65 and ECDSA signatures. Never sign in the browser."));
 const list=el("dl",undefined,"evidence");
 for(const [l,v] of [["Transport","HTTPS POST; exact binary body; no redirects"],["Request headers","X-IPN-Operation, X-IPN-Key, X-IPN-Request, X-IPN-Time, X-IPN-PQ, X-IPN-EC"],["Response headers","X-IPN-Response-Key, X-IPN-Response-Time, X-IPN-Response-PQ, X-IPN-Response-EC"],["Signing","Use HybridVerifier.signingInput and the independently provisioned SigningDomain; verify both response signatures"],["Ambiguous submission","Persist the exact envelope; retry only while fresh, otherwise inquire on the original UUID. Admission is not settlement."],["Settlement evidence","Verify with independent scheme/core trust and original payment binding; never credit twice"]])list.append(el("dt",l),el("dd",v));
 p.append(list,el("h2","Connection and configured credential diagnostics"),el("p","Only a fixed native directory read can be submitted. Configured trust metadata is not live certificate enrollment or revocation evidence. A successful read is not certification or payment readiness.","muted"));
 const tools=el("div",undefined,"table-tools"),connection=el("button","Check signed connection","secondary"),credentials=el("button","Inspect configured credentials","secondary"),result=el("div");
 result.setAttribute("role","status");tools.append(connection,credentials);p.append(tools,result);$("content").append(p);
 let busy=false;
 async function check(kind){
  if(busy||token!==epoch)return;
  busy=true;connection.disabled=true;credentials.disabled=true;const id=crypto.randomUUID();
  result.textContent="Checking "+kind+"…";
  try{
   const raw=await readJson(sameOriginPath(session.actions.developerCheck,location.href),signal,kind+"|"+id,"developer-check");
   if(token!==epoch)return;
   const fields=parseDeveloperCheck(raw,session.identity.scope,id,kind),dl=el("dl",undefined,"evidence");
   for(const [l,v] of fields)dl.append(el("dt",l),el("dd",v));
   result.replaceChildren(dl,el("p","Independent integration certification, payment conformance and live operational acceptance are not established.","muted"));
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("Developer access denied or scope mismatch.");return;}
   const hint=errorHint(e);
   result.textContent="Diagnostic unavailable or unverified"+(hint?" ("+hint+")":"")+". No connection or readiness conclusion.";
  }finally{if(token===epoch){busy=false;connection.disabled=false;credentials.disabled=false;}}
 }
 connection.addEventListener("click",()=>check("connection"));credentials.addEventListener("click",()=>check("credentials"));
}
async function buildCertification(token,signal){
 if(token!==epoch)return;
 const p=el("article",undefined,"panel"),body=el("div","Verifying independently published test evidence…");
 p.append(el("h2","Institutional integration evidence"),el("p","Original test reports and both issuer signatures are checked by the server. Evidence is from a designated test network; it does not grant production certification or approval.","muted"),body);
 $("content").append(p);
 try{
  const raw=await readJson(sameOriginPath(session.endpoints.developer.certification,location.href),signal);
  if(token!==epoch)return;
  const data=parseIntegrationEvidence(raw,session.identity.scope),dl=el("dl",undefined,"evidence");
  for(const [l,v] of [["Participant",data.participant],["Test network",data.testNetwork],["Build SHA",data.build],["Run UUID",data.run],["Independent publisher key",data.issuer],["Published at",data.publishedAt]])dl.append(el("dt",l),el("dd",v));
  const table=el("table"),head=el("thead"),tr=el("tr");
  for(const name of ["Test category","Tests","Failures","Errors","Skipped","Reported outcome","Report SHA-256"]){const th=el("th",name);th.scope="col";tr.append(th);}
  head.append(tr);table.append(head);const tbody=el("tbody");
  for(const row of data.checks){const r=el("tr");for(const v of [row.check,row.tests,row.failures,row.errors,row.skipped,row.result,row.sha256])r.append(el("td",String(v)));tbody.append(r);}
  table.append(tbody);const wrap=el("div",undefined,"table-wrap");wrap.append(table);
  body.replaceChildren(dl,wrap,el("p","No-failure reports do not prove suite completeness or live readiness. Independent runner provenance and formal approval remain separate.","muted"));
 }catch(e){
  if(token!==epoch)return;
  if(e instanceof AccessError||e instanceof ScopeError){invalidate("Certification evidence access denied or scope mismatch.");return;}
  const hint=errorHint(e);
  body.textContent="No current, verified evidence bundle available"+(hint?" ("+hint+")":"")+". Integration readiness is not established.";
 }
}
async function buildNetworkTelemetry(token,signal){
 const p=el("article",undefined,"panel"),body=el("div","Verifying published telemetry…");
 p.append(el("h2","Network operational telemetry"),el("p","Signed collector observations of configured private role endpoints. Receipt throughput is completed messages per second, not settled-payment TPS. Percentiles are histogram upper bounds, not exact timings. Do not sum duplicated participant windows across workers.","muted"),body);
 $("content").append(p);
 try{
  const raw=await readJson(sameOriginPath(session.endpoints.operator.network,location.href),signal);
  if(token!==epoch)return;
  const data=parseNetworkTelemetry(raw,session.identity.scope,session);
  body.replaceChildren(el("p","Publication: "+data.asOf));
  for(const s of data.sources){
   const section=el("section",undefined,"inquiry"),dl=el("dl",undefined,"evidence");
   section.append(el("h3",s.source+" · "+s.role));
   for(const [l,v] of [["Health observation",s.health],["Sampled at",s.observedAt],["Pool active / capacity",s.pool?s.pool.active+" / "+s.pool.capacity:"Unavailable"],["Pool idle",s.pool?.idle??"Unavailable"],["Waiting for pool connection",s.pool?.pending??"Unavailable"],["Process-lifetime samples",s.process?.count??"Unavailable"]])dl.append(el("dt",l),el("dd",v));
   if(s.process)for(const [i,l] of ["p50","p95","p99","p99.9"].entries())dl.append(el("dt","Process lifetime "+l),el("dd",s.process.latency[i]));
   if(s.lanes){
    dl.append(el("dt","Active clearing lanes / configured"),el("dd",s.lanes.active+" / "+s.lanes.configured),
     el("dt","Lifetime lane occupancy (includes DB waits and empty polls)"),el("dd",s.lanes.occupancy));
   }
   if(s.authorityWait){
    dl.append(el("dt","Authority executor wait samples"),el("dd",s.authorityWait.count));
    for(const [i,l] of ["p50","p95","p99","p99.9"].entries())dl.append(el("dt","Local authority executor wait "+l),el("dd",s.authorityWait.latency[i]));
   }
   section.append(dl);
   if(s.receipts.length){
    section.append(el("p","Durable admission-to-result window: "+s.window+" seconds"));
    const table=el("table"),head=el("thead"),tr=el("tr");
    for(const l of ["Operation","Completed","Failed","Messages/s","p50","p95","p99","p99.9"]){const th=el("th",l);th.scope="col";tr.append(th);}
    head.append(tr);table.append(head);const rows=el("tbody");
    for(const r of s.receipts){const row=el("tr");for(const v of [r.operation,r.completed,r.failed,r.rate,...r.latency])row.append(el("td",v));rows.append(row);}
    table.append(rows);const wrap=el("div",undefined,"table-wrap");wrap.append(table);section.append(wrap);
   }else section.append(el("p","Receipt-window telemetry unavailable for this source.","muted"));
   body.append(section);
  }
  body.append(el("p","This process-only panel does not measure ledger settlement throughput, full admission-to-authority wait, exact database lock contention or settlement backlog; consult the separate durable financial panel when configured. Lane occupancy is not CPU utilization; authority wait excludes the durable queue before submission. Health is a point observation, not an availability SLA.","muted"));
 }catch(e){
  if(token!==epoch)return;
  if(e instanceof AccessError||e instanceof ScopeError){invalidate("Telemetry access denied or scope mismatch.");return;}
  const hint=errorHint(e);
  body.textContent="Current signed telemetry unavailable or invalid"+(hint?" ("+hint+")":"")+". No network status established.";
 }
}
async function buildDurableTelemetry(token,signal){
 const p=el("article",undefined,"panel"),body=el("div","Verifying durable financial observations…");
 p.append(el("h2","Durable financial performance"),el("p","Committed ledger settlement postings, bounded backlog observations and sampled PostgreSQL lock waits. Counts exclude non-ledger activity; no customer data or balances.","muted"),body);$("content").append(p);
 try{
  const raw=await readJson(sameOriginPath(session.endpoints.operator.durableTelemetry,location.href),signal);
  if(token!==epoch)return;
  const d=parseDurableTelemetry(raw,session.identity.scope,session),dl=el("dl",undefined,"evidence");
  for(const [l,v] of [["Measurement interval",d.from+" — "+d.until],["Committed settlement postings",d.delta],["Settlement postings / second",d.rate],
   ["Authority queue (including leased work)",d.authority.count],["Oldest sampled authority admission age",d.authority.age],
   ["Dispatch queue (including leased work)",d.dispatch.count],["Oldest sampled dispatch admission age",d.dispatch.age],
   ["Outstanding ledger transfers",d.outstanding.count],["Oldest sampled outstanding transfer age",d.outstanding.age],
   ["Lock-waiting backends at observation",d.locks],["Longest observed lock wait age",d.lockAge],["Published",d.asOf]])dl.append(el("dt",l),el("dd",v));
  body.replaceChildren(dl,el("p","Truncated counts and ages are lower bounds. Queue ages are not first-worker-start latency. Lock waits are point samples, not cumulative wait time. Posting rate is not all platform payment TPS; claims or other non-ledger activity are not counted.","muted"));
 }catch(e){
  if(token!==epoch)return;
  if(e instanceof AccessError||e instanceof ScopeError){invalidate("Durable telemetry access denied or scope mismatch.");return;}
  const hint=errorHint(e);
  body.textContent="Verified durable financial observations unavailable"+(hint?" ("+hint+")":"")+".";
 }
}
function buildFxRequest(token,signal){
 if(!session.actions.platformFxRequest)return;
 const p=el("article",undefined,"panel");
 p.append(el("h2","Request an FX quote"),el("p","Use the references already recorded by your platform. The licensed FX partner supplies the rate and the network determines applicable terms. This request does not initiate a payout.","muted"));
 const inputs=[];
 for(const [id,title,max] of [["fx-quote-id","Original quote UUID",36],["fx-claim-id","Claim UUID",36],["fx-business-id","Platform business reference UUID",36],["fx-currency","Source currency (ISO code)",3],["fx-amount","Source amount",21]]){
  const input=el("input"),label=el("label",title);
  input.id=id;input.maxLength=max;input.autocomplete="off";input.spellcheck=false;label.htmlFor=id;
  if(id==="fx-amount")input.inputMode="decimal";
  inputs.push(input);p.append(label,input);
 }
 const confirmed=el("input");confirmed.type="checkbox";confirmed.id="fx-retained";
 const label=el("label","These references and terms have been recorded in our platform's durable records.");label.htmlFor=confirmed.id;
 const submit=el("button","Request authorized quote","secondary"),resetBtn=el("button","New request","secondary"),result=el("div");result.setAttribute("role","status");
 resetBtn.hidden=true;
 const row=el("div",undefined,"table-tools");row.append(confirmed,label,submit,resetBtn);p.append(row,result);
 for(const input of inputs)input.addEventListener("input",()=>{confirmed.checked=false;result.replaceChildren();});
 resetBtn.addEventListener("click",()=>{
  inputs.forEach(i=>{i.value="";i.disabled=false;});confirmed.checked=false;confirmed.disabled=false;submit.disabled=false;result.replaceChildren();resetBtn.hidden=true;inputs[0].focus();
 });
 submit.addEventListener("click",async()=>{
  if(token!==epoch||submit.disabled)return;
  let command;try{command=fxRequest(...inputs.map(i=>i.value.trim()),session);}catch{result.textContent="Enter canonical UUIDs, a non-"+session.settlementCurrency+" currency code and a positive decimal amount.";return;}
  if(!confirmed.checked){result.textContent="Record the original references and terms before submitting.";return;}
  const quote=inputs[0].value.trim();
  submit.disabled=true;confirmed.disabled=true;inputs.forEach(i=>i.disabled=true);resetBtn.hidden=true;
  result.textContent="Requesting quote "+quote+" — awaiting authenticated intake receipt.";
  try{
   const raw=await readJson(sameOriginPath(session.actions.platformFxRequest,location.href),signal,command,"platform-fx-request",true);
   if(token!==epoch)return;
   const data=parseFxRequestReceipt(raw,session.identity.scope,command,session),dl=el("dl",undefined,"evidence");
   for(const [l,v] of data.fields)dl.append(el("dt",l),el("dd",v));
   result.replaceChildren(el("p","FX request receipt · "+data.asOf),dl,el("p","Use the separate monitoring workspace to check the original quote. A quote is not conversion, funding or settlement.","muted"));
  }catch(e){
   if(token!==epoch)return;
   if(e instanceof AccessError||e instanceof ScopeError){invalidate("FX request access denied or scope mismatch. Reconcile the original quote in the monitoring workspace.");return;}
   const hint=errorHint(e);
   result.textContent="Quote "+quote+" — outcome unknown"+(hint?" ("+hint+")":"")+". Check the original reference in the separate monitoring workspace before taking another action.";
  }finally{if(token===epoch)resetBtn.hidden=false;}
 });
 $("content").append(p);
}
function buildPlatform(token,signal){
 if(!session.actions.platformStatus)return;
 const p=el("article",undefined,"panel");
 p.append(el("h2","Platform payment monitoring"),el("p","Look up original references only. This workspace cannot create a payout, quote or batch, resend a webhook or release funds. Observations come from the existing platform API over mutual TLS; they are not independent settlement proofs.","muted"));
 for(const [kind,title,description] of [["payout","Single payout","Original platform business reference UUID"],["batch","Payout batch","Original batch UUID"],["fx","FX quote","Original quote UUID"],["webhook","Webhook delivery","Original event UUID"]]){
  const section=el("section",undefined,"inquiry"),input=el("input"),button=el("button","Check status","secondary"),status=el("div"),output=el("div"),label=el("label",title);
  input.id="platform-"+kind;input.maxLength=36;input.autocomplete="off";input.spellcheck=false;label.htmlFor=input.id;input.placeholder=description;
  const group=el("div",undefined,"table-tools");group.append(input,button);section.append(label,el("p",description,"muted"),group,status,output);p.append(section);status.setAttribute("role","status");status.setAttribute("aria-live","polite");
  let generation=0;
  input.addEventListener("input",()=>{generation++;button.disabled=false;status.replaceChildren();output.replaceChildren();});
  async function check(){
   if(token!==epoch||button.disabled)return;
   let id;try{id=reference(input.value.trim());}catch{status.textContent="Enter the original canonical UUID.";output.replaceChildren();return;}
   const run=++generation;button.disabled=true;status.textContent="Retrieving status…";output.replaceChildren();
   try{
    const raw=await readJson(sameOriginPath(session.actions.platformStatus,location.href),signal,kind+"|"+id,"platform-status");
    if(token!==epoch)return;
    const data=parsePlatformStatus(raw,session.identity.scope,id,kind,session);if(run!==generation)return;
    status.replaceChildren(el("p","Observed at "+data.asOf,"muted"));
    if(data.absent)status.append(el("p","No matching record. Outcome not established."));
    else{
     const dl=el("dl",undefined,"evidence");for(const [l,v] of data.fields)dl.append(el("dt",l),el("dd",v));output.append(dl);
     if(data.rows.length){
      const table=el("table"),thead=el("thead"),tr=el("tr");
      for(const l of ["Item","Reference","Claim","Amount","State","Meaning","Expiry","Details"]){const th=el("th",l);th.scope="col";tr.append(th);}
      thead.append(tr);table.append(thead);const tbody=el("tbody");
      for(const fields of data.rows){
       const row=el("tr");for(const v of fields)row.append(el("td",v));
       const cell=el("td"),open=el("button","Inspect payout","secondary");
       open.addEventListener("click",()=>populateAuthorizedField($("platform-payout"),reference(fields[1])));
       cell.append(open);row.append(cell);tbody.append(row);
      }
      table.append(tbody);const wrap=el("div",undefined,"table-wrap");wrap.append(table);output.append(wrap);
     }
     if(kind==="fx"||kind==="webhook"){
      const correlated=data.fields.find(([label])=>label==="Platform reference")?.[1];
      if(correlated){
       const open=el("button","Inspect related payout","secondary");
       open.addEventListener("click",()=>populateAuthorizedField($("platform-payout"),reference(correlated)));
       output.append(open);
      }
     }
     if(kind==="fx")output.append(el("p","Quote or binding is not proof of conversion or allocation.","muted"));
     if(kind==="webhook")output.append(el("p","Acknowledgement is callback transport evidence only, not beneficiary credit.","muted"));
    }
   }catch(e){
    if(token!==epoch||signal.aborted)return;
    if(e instanceof AccessError||e instanceof ScopeError){invalidate("Platform access denied or scope mismatch.");return;}
    const hint=errorHint(e);
    if(run===generation){status.textContent=(hint?"Status unavailable ("+hint+")":"Status unavailable.")+" No financial outcome established.";output.replaceChildren();}
   }finally{if(token===epoch&&run===generation)button.disabled=false;}
  }
  button.addEventListener("click",check);input.addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();check();}});
 }
 $("content").append(p);
}
async function openView(key){
 if(!session?.views.includes(key))return;
 const token=++epoch;aborter?.abort();aborter=new AbortController();const signal=aborter.signal;view=key;reset();
 const spec=VIEWS[key];$("heading").textContent=spec.title;$("description").textContent=spec.description;$("refresh").hidden=false;
 for(const b of $("navigation").children)b.setAttribute("aria-current",String(b.dataset.view===key));
 notice("Loading authorized data…");
 const links=session.workflows[key];
 if(links&&Object.keys(links).length){
  const p=el("article",undefined,"panel");p.append(el("h2","Authorized institutional workflows"),el("p","Continue in the existing institution-controlled workflow. Opening a link does not approve or execute a financial action.","muted"));
  const group=el("div",undefined,"table-tools");
  for(const [id,path] of Object.entries(links)){const a=el("a",WORKFLOWS[key][id],"secondary workflow");a.href=sameOriginPath(path,location.href).href;group.append(a);}
  p.append(group);$("content").append(p);
 }
 if(key==="participant"){buildClaimSubmission(token,signal);buildReview(token,signal);buildInquiries(token,signal);}
 if(key==="operator")buildGovernance(token,signal);
 if(key==="developer")buildDeveloper(token,signal);
 if(key==="platform"){buildFxRequest(token,signal);buildPlatform(token,signal);}
 if(key==="registrar"){buildCases(token,signal);buildOnboarding(token,signal);buildCompliance(token,signal);buildTracking(token,signal);}
 if(key==="developer"&&session.endpoints.developer?.certification)await buildCertification(token,signal);
 if(token!==epoch)return;
 const signedNetwork=key==="operator"&&session.telemetryMode==="signed"&&Boolean(session.endpoints.operator?.network);
 if(signedNetwork)await buildNetworkTelemetry(token,signal);
 if(token!==epoch)return;
 if(key==="operator"&&session.endpoints.operator?.durableTelemetry)await buildDurableTelemetry(token,signal);
 if(token!==epoch)return;
 const work=spec.sections.filter(section=>session.endpoints[key]?.[section]).filter(section=>(section!=="certification"||key!=="developer")&&(section!=="network"||!signedNetwork)&&section!=="durableTelemetry").map(section=>[section,buildPanel(section)]);
 // Sequential requests bound gateway load and leave each section independently recoverable.
 for(const [section,state] of work){if(token!==epoch)break;await loadSection(section,state,"0",token,signal);}
 if(token===epoch)notice((session.actions.claimSubmit&&key==="participant"?"Authorized claim submission workspace":session.actions.review&&key==="participant"?"Authorized review workspace":session.actions.governance&&key==="operator"?"Authorized governance workspace":key==="registrar"&&Object.keys(session.actions).length?"Authorized onboarding workspace":key==="platform"&&session.actions.platformFxRequest?"Authorized FX intake workspace":"Read-only view")+" · Individual sections show their source timestamp or availability.");
}
async function connect(preferred=null){
 invalidate("Connecting to your institutional session…");const token=epoch;aborter=new AbortController();
 try{
  // Relative bootstrap is the browser contract, not a native IPN financial endpoint.
  const raw=await readJson(new URL("./session",document.baseURI),aborter.signal);if(token!==epoch)return;
  session=parseSession(raw,location.href);$("identity").textContent=session.identity.displayName+" · "+session.identity.scope;$("environment").textContent=session.environment;
  for(const key of session.views){const b=el("button",VIEWS[key].title);b.dataset.view=key;b.addEventListener("click",()=>openView(key));$("navigation").append(b);}
  $("nav-empty").hidden=session.views.length>0;
  if(session.views.length)await openView(session.views.includes(preferred)?preferred:session.views[0]);else notice("No dashboard access has been granted to this session.");
 }catch(e){if(token!==epoch)return;invalidate(e instanceof AccessError?"Authentication required or access denied.":"No authorized browser data interface is connected. No financial data is displayed.");}
}
$("refresh").addEventListener("click",()=>{if(view)connect(view);});
$("reconnect").addEventListener("click",()=>connect());
let resumeView=null;
document.addEventListener("visibilitychange",()=>{
 if(document.visibilityState==="hidden"){
  resumeView=view;
  if(pendingMutations>0){hiddenDuringMutation=true;}
  else invalidate("Workspace hidden. Reconnect on return.");
 }else if(document.visibilityState==="visible"){
  if(hiddenDuringMutation){hiddenDuringMutation=false;return;}
  const preferred=resumeView;resumeView=null;connect(preferred);
 }
});
window.addEventListener("pagehide",()=>invalidate("Disconnected."));
window.addEventListener("pageshow",e=>{if(e.persisted)connect();});
connect();
