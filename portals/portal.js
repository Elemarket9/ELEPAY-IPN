import {VIEWS,SECTIONS,parseSession,parseSection,display,sameOriginPath,WORKFLOWS,filterRows,statesFor} from "./portal-model.mjs";
const $=id=>document.getElementById(id);
let session=null,view=null,epoch=0,aborter=null;
const panels=new Map();
const limit=2*1024*1024;
class AccessError extends Error{}
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;}
function notice(text){$("notice").textContent=text;}
function reset(){panels.clear();$("cards").replaceChildren();$("content").replaceChildren();}
function invalidate(message){epoch++;aborter?.abort();session=null;view=null;reset();$("navigation").replaceChildren();$("nav-empty").hidden=false;$("refresh").hidden=true;$("identity").textContent="Not connected";$("environment").textContent="";$("heading").textContent="Connect to IPN";$("description").textContent="Your authorized dashboards will appear after connection.";notice(message);}
async function readJson(url,signal){
 if(url.origin!==location.origin)throw new Error("Cross-origin endpoint denied");
 const r=await fetch(url,{method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error",headers:{"Accept":"application/json"},signal:AbortSignal.any([signal,AbortSignal.timeout(15000)])});
 if(r.status===401||r.status===403)throw new AccessError("Access denied or session expired");
 if(!r.ok||!/^application\/json(?:\s*;|$)/i.test(r.headers.get("content-type")||"")||!r.body)throw new Error("Data unavailable");
 const reader=r.body.getReader();let size=0;const decoder=new TextDecoder("utf-8",{fatal:true});let text="";
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>limit)throw new Error("Response too large");text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
 return JSON.parse(text);
}
function card(label,value){const d=el("div",undefined,"card");d.append(el("small",label),el("strong",value));return d;}
function buildPanel(key){
 const spec=SECTIONS[key],p=el("article",undefined,"panel"),head=el("div",undefined,"panel-head"),body=el("div"),stamp=el("small","","muted");
 head.append(el("h2",spec.title),stamp);p.append(head,body);
 const state={p,body,stamp,busy:false,history:[]};panels.set(key,state);$("content").append(p);return state;
}
function renderData(key,data,state){
 const spec=SECTIONS[key];state.body.replaceChildren();state.stamp.textContent="As of "+data.asOf;
 if(spec.type==="metrics"){
  const grid=el("div",undefined,"cards");
  spec.fields.forEach(([field,label,type])=>grid.append(card(label,display(data.metrics[field],type,data.metrics.currency))));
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
  spec.fields.forEach(([,label])=>{const th=el("th",label);th.scope="col";tr.append(th);});thead.append(tr);
  for(const item of items){const row=el("tr");spec.fields.forEach(([field,,type])=>row.append(el("td",display(item[field],type,item.currency??data.currency))));tbody.append(row);}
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
 state.busy=true;state.cursor=cursor;state.stamp.textContent="";state.body.replaceChildren(el("p","Loading…","muted"));
 try{
  const path=session.endpoints[view]?.[key];
  if(!path){state.body.replaceChildren(el("p","Not available through this session's authorized interface.","muted"));return;}
  const url=sameOriginPath(path,location.href);if(cursor!=="0")url.searchParams.set("cursor",cursor);
  const payload=await readJson(url,signal);if(token!==epoch)return;
  const data=parseSection(key,payload,session.identity.scope,cursor);renderData(key,data,state);
 }catch(e){if(token!==epoch||signal.aborted)return;if(e instanceof AccessError){invalidate("Session expired or access denied. Reconnect to continue.");return;}
 state.body.replaceChildren(el("p","Unable to retrieve data. No cached or assumed values are displayed.","muted"));
 const retry=el("button","Retry","secondary");retry.addEventListener("click",()=>loadSection(key,state,cursor,epoch,aborter.signal));state.body.append(retry);
 }finally{state.busy=false;}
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
 const work=spec.sections.map(section=>[section,buildPanel(section)]);
 // Sequential requests bound gateway load and leave each section independently recoverable.
 for(const [section,state] of work){if(token!==epoch)break;await loadSection(section,state,"0",token,signal);}
 if(token===epoch)notice("Read-only view · Individual sections show their source timestamp or availability.");
}
async function connect(){
 invalidate("Connecting to your institutional session…");const token=epoch;aborter=new AbortController();
 try{
  // Relative bootstrap is the browser contract, not a native IPN financial endpoint.
  const raw=await readJson(new URL("./session",document.baseURI),aborter.signal);if(token!==epoch)return;
  session=parseSession(raw,location.href);$("identity").textContent=session.identity.displayName+" · "+session.identity.scope;$("environment").textContent=session.environment;
  for(const key of session.views){const b=el("button",VIEWS[key].title);b.dataset.view=key;b.addEventListener("click",()=>openView(key));$("navigation").append(b);}
  $("nav-empty").hidden=session.views.length>0;
  if(session.views.length)await openView(session.views[0]);else notice("No dashboard access has been granted to this session.");
 }catch(e){if(token!==epoch)return;invalidate(e instanceof AccessError?"Authentication required or access denied.":"No authorized browser data interface is connected. No financial data is displayed.");}
}
$("refresh").addEventListener("click",()=>{if(view)openView(view);});
$("reconnect").addEventListener("click",connect);
window.addEventListener("pagehide",()=>invalidate("Disconnected."));
window.addEventListener("pageshow",e=>{if(e.persisted)connect();});
connect();
