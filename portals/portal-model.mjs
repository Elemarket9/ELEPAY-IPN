// UI schema and validation only. No financial data, credentials or deployment URLs.
export const VIEWS = Object.freeze({
 participant:{title:"Institution overview",description:"Monitor your institution's authorized transactions, liquidity and risk alerts.",sections:["liquidity","events","risk","liquidityAlerts","directory","statements","certificates"]},
 operator:{title:"Network operations",description:"Monitor network health, participants and authorized operational evidence.",sections:["network","participants","settlements","incidents","governance","reconciliation","certificates"]},
 oversight:{title:"Regulatory oversight",description:"Review authorized financial, governance and reconciliation evidence.",sections:["network","statistics","reconciliation","governance","incidents"]},
 developer:{title:"Developer integration",description:"Explore approved native interfaces, integration and certification evidence.",sections:["api","certification","certificates"]}
});
export const SECTIONS=Object.freeze({
 liquidity:{title:"Settlement liquidity",type:"metrics",fields:[["available","Available liquidity","money"],["reserved","Reserved liquidity","money"],["openTransfers","Open transfers"],["lowLiquidity","Low liquidity"],["oldestPending","Oldest pending"]]},
 network:{title:"Network overview",type:"metrics",fields:[["liquidity","Network liquidity","money"],["online","Participants online"],["total","Total participants"],["settledValue","Settled value","money"],["throughput","Transactions / second"],["p99Millis","p99 latency (ms)"]]},
 events:{title:"Transaction events",array:"events",fields:[["sequence","Sequence"],["transferId","Transfer"],["kind","Event"],["sender","Sender"],["receiver","Receiver"],["amount","Amount","money"]]},
 risk:{title:"Fraud review queue",array:"alerts",fields:[["transferId","Transfer"],["reason","Risk reason"],["amount","Amount","money"],["reviewState","Review state"]]},
 liquidityAlerts:{title:"Liquidity alerts",array:"alerts",fields:[["sequence","Sequence"],["kind","Alert"],["available","Available","money"],["floor","Threshold","money"],["raisedAt","Raised"]]},
 directory:{title:"Routable institutions",array:"participants",fields:[["id","Participant ID"],["name","Institution"],["type","Type"]]},
 participants:{title:"Participant health",array:"participants",fields:[["id","Participant ID"],["name","Institution"],["type","Type"],["status","State"],["lastSeen","Last seen"]]},
 settlements:{title:"Settlement records",array:"settlements",fields:[["transferId","Transfer"],["status","State"],["amount","Amount","money"],["settledAt","Recorded at"],["proofStatus","Evidence state"]]},
 incidents:{title:"Security incidents",array:"incidents",fields:[["id","Incident"],["participant","Scope"],["severity","Severity"],["status","State"],["raisedAt","Raised"]]},
 governance:{title:"Governance evidence",array:"proposals",fields:[["id","Reference"],["scope","Scope"],["action","Action"],["status","State"],["createdAt","Created"]]},
 reconciliation:{title:"Reconciliation evidence",array:"checks",fields:[["check","Check"],["status","Result"],["asOf","As of"],["detail","Detail"]]},
 statistics:{title:"Published daily network statistics",array:"statistics",fields:[["day","Business day"],["submitted","Submitted"],["settled","Settled"],["rejected","Rejected"],["in_flight","In flight"],["settled_value","Settled value (GHS)"],["median_settle_ms","Median settlement (ms)"],["p95_settle_ms","p95 settlement (ms)"],["participants_active","Active senders"]]},
 statements:{title:"Statements",array:"statements",fields:[["id","Statement"],["from","From"],["to","To"],["status","State"]]},
 certificates:{title:"Credential metadata",array:"certificates",fields:[["keyId","Key ID"],["purpose","Purpose"],["validUntil","Expiry"],["status","State"]]},
 api:{title:"Native API reference",array:"endpoints",fields:[["method","Method"],["path","Path"],["operation","Signed operation"],["description","Purpose"]]},
 certification:{title:"Integration certification",array:"checks",fields:[["check","Check"],["status","Result"],["detail","Evidence"]]}
});
// Workflow destinations are supplied by the authenticated serving institution, never guessed.
export const WORKFLOWS=Object.freeze({
 participant:{review:"Open bank fraud review",treasury:"Open bank treasury workflow",reconciliation:"Open reconciliation workflow"},
 operator:{governance:"Open operator governance",incident:"Open incident response",onboarding:"Open participant onboarding"},
 oversight:{reporting:"Open authorized reporting"},
 developer:{certification:"Open integration certification",credentials:"Open credential management"}
});
// Read-only inquiries: route selection is session-provided; these are presentation contracts.
export const INQUIRIES=Object.freeze({
 request:{title:"Request receipt lookup",parameter:"requestId",description:"Look up the original transport request. A receipt is not settlement finality.",fields:[["processing","Processing"],["transferId","Transfer reference"],["status","Receipt state"],["error","Error code"]]},
 finality:{title:"Settlement evidence lookup",parameter:"transferId",description:"Check evidence availability. Missing evidence does not mean a transfer was rejected.",fields:[["evidenceState","Evidence availability"],["keyId","Core evidence key"],["verificationState","Institution-reported verification state"]]},
 review:{title:"Fraud review receipt lookup",parameter:"requestId",description:"Check the sending bank's recorded review request. Acceptance does not mean settlement.",fields:[["processing","Processing"]]}
});
export function object(value){return value!==null&&typeof value==="object"&&!Array.isArray(value);}
const has=(obj,key)=>Object.hasOwn(obj,key);
const validText=(v)=>typeof v==="string"&&v.length>0&&v.length<=256;
export function sameOriginPath(value,base){
 if(typeof value!=="string"||!value.startsWith("/")||value.startsWith("//")||/[\\\s#?%]/u.test(value))throw new Error("Invalid endpoint path");
 const url=new URL(value,base);
 if(url.origin!==new URL(base).origin||url.pathname!==value||url.username||url.password)throw new Error("Invalid endpoint origin");
 return url;
}
export function parseSession(value,base){
 if(!object(value)||value.schema!=="ipn-portal-session-v1"||!object(value.identity)||
 !validText(value.identity.displayName)||!validText(value.identity.scope)||!validText(value.environment)||
 !Array.isArray(value.views)||!object(value.endpoints))throw new Error("Invalid session contract");
 if(value.views.length>Object.keys(VIEWS).length||new Set(value.views).size!==value.views.length||
 value.views.some(v=>typeof v!=="string"||!has(VIEWS,v)))throw new Error("Unknown view");
 const endpoints=Object.create(null);
 const allowed=new Set(value.views.flatMap(v=>VIEWS[v].sections));
 for(const [view,config] of Object.entries(value.endpoints)){
   if(!value.views.includes(view)||!object(config))throw new Error("Unexpected view endpoint");
   endpoints[view]=Object.create(null);
   for(const [key,path] of Object.entries(config)){
     if(!allowed.has(key)||!VIEWS[view].sections.includes(key))throw new Error("Unexpected section endpoint");
     endpoints[view][key]=sameOriginPath(path,base).pathname;
   }
 }
 const workflows=Object.create(null);
 if(has(value,"workflows")){
   if(!object(value.workflows))throw new Error("Invalid workflow manifest");
   for(const [view,routes] of Object.entries(value.workflows)){
     if(!value.views.includes(view)||!object(routes))throw new Error("Unexpected workflow scope");
     workflows[view]=Object.create(null);
     for(const [key,path] of Object.entries(routes)){
       if(!has(WORKFLOWS[view],key))throw new Error("Unknown workflow");
       workflows[view][key]=sameOriginPath(path,base).pathname;
     }
   }
 }
 const inquiries=Object.create(null);
 if(has(value,"inquiries")){
   if(!object(value.inquiries)||!value.views.includes("participant"))throw new Error("Unexpected inquiry access");
   for(const [key,path] of Object.entries(value.inquiries)){
     if(!has(INQUIRIES,key))throw new Error("Unknown inquiry");
     inquiries[key]=sameOriginPath(path,base).pathname;
   }
 }
 const actions=Object.create(null);
 const governanceOperations=[];
 if(has(value,"actions")){
   if(!object(value.actions))throw new Error("Unexpected action scope");
   for(const [key,path] of Object.entries(value.actions)){
     if(!((key==="review"&&value.views.includes("participant"))||(key==="governance"&&value.views.includes("operator"))))throw new Error("Unknown action");
     actions[key]=sameOriginPath(path,base).pathname;
   }
 }
 if(has(value,"governanceOperations")){
   if(!actions.governance||!Array.isArray(value.governanceOperations)||new Set(value.governanceOperations).size!==value.governanceOperations.length||
      value.governanceOperations.some(op=>!has(GOVERNANCE,op)))throw new Error("Invalid governance permissions");
   governanceOperations.push(...value.governanceOperations);
 }
 return {identity:{displayName:value.identity.displayName,scope:value.identity.scope},environment:value.environment,views:[...value.views],endpoints,workflows,inquiries,actions,governanceOperations};
}
export function cursor(value){
 if(typeof value==="number"&&Number.isSafeInteger(value)&&value>=0)value=String(value);
 if(typeof value!=="string"||!/^(0|[1-9][0-9]{0,18})$/.test(value)||BigInt(value)>9223372036854775807n)throw new Error("Invalid cursor");
 return value;
}
export function display(value,type,currency){
 if(value===null||value===undefined)return "Unavailable";
 if(type==="money"){
   if(typeof value!=="string"||!/^\d{1,16}\.\d{4}$/.test(value)||typeof currency!=="string"||!/^[A-Z]{3}$/.test(currency))return "Unavailable";
   const [whole,fraction]=value.split(".");
   return currency+" "+whole.replace(/\B(?=(\d{3})+(?!\d))/g,",")+"."+fraction;
 }
 if(typeof value==="boolean")return value?"Yes":"No";
 if(typeof value==="number"&&Number.isFinite(value)&&Math.abs(value)<=Number.MAX_SAFE_INTEGER)return String(value);
 if(typeof value==="string"&&value.length<=2048)return value;
 return "Unavailable";
}
export class ScopeError extends Error{}
function requireScope(payload,scope){
 if(object(payload)&&payload.scope!==scope)throw new ScopeError("Response does not match the active authorization scope");
}
const NATIVE_SECTIONS=new Set(["liquidity","events","risk","liquidityAlerts","directory"]);
function decodeNative(key,payload,previousCursor){
 if(!NATIVE_SECTIONS.has(key)||payload.section!==key||payload.cursor!==cursor(previousCursor)||
 typeof payload.nativeBodyBase64!=="string"||payload.nativeBodyBase64.length>1398104)throw new Error("Invalid native read correlation");
 const bytes=Uint8Array.from(atob(payload.nativeBodyBase64),c=>c.charCodeAt(0));
 if(!bytes.length||bytes.length>1048576)throw new Error("Invalid native read size");
 const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
 // Native IPN emits cursor/sequence as JSON integers, including values beyond JS safe integers.
 // Modern browsers expose the original number lexeme. If unavailable, reject unsafe values rather than round.
 const data=JSON.parse(source,(field,value,context)=>{
   if((field==="sequence"||field==="nextCursor")&&typeof value==="number"){
     if(context?.source!==undefined)return cursor(context.source);
     return cursor(value);
   }
   return value;
 });
 if(!object(data))throw new Error("Invalid native data");
 return {schema:"ipn-portal-data-v1",scope:payload.scope,asOf:payload.asOf,data};
}
export function parseSection(key,payload,scope,previousCursor="0"){
 requireScope(payload,scope);
 if(object(payload)&&payload.schema==="ipn-portal-native-read-v1")payload=decodeNative(key,payload,previousCursor);
 if(object(payload)&&payload.schema==="ipn-portal-publication-v1"){
   if(key!=="statistics"||previousCursor!=="0"||typeof payload.reportBase64!=="string"||payload.reportBase64.length>350000)throw new Error("Invalid publication");
   const report=parseReport(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.reportBase64),c=>c.charCodeAt(0))),"daily-statistics");
   if(!/^\d{4}-\d{2}-\d{2}$/.test(payload.from)||!/^\d{4}-\d{2}-\d{2}$/.test(payload.to)||payload.from>payload.to||report.rows.some(r=>r[0]<payload.from||r[0]>payload.to))throw new Error("Invalid publication period");
   payload={schema:"ipn-portal-data-v1",scope:payload.scope,asOf:payload.asOf,period:{from:payload.from,to:payload.to},data:{statistics:report.rows.map(r=>Object.fromEntries(report.columns.map((c,i)=>[c,r[i]])))}};
 }
 if(!has(SECTIONS,key)||!object(payload)||payload.schema!=="ipn-portal-data-v1"||payload.scope!==scope||
 !validText(payload.asOf)||!Number.isFinite(Date.parse(payload.asOf))||!object(payload.data))throw new Error("Invalid or out-of-scope data");
 const spec=SECTIONS[key],data=payload.data;
 if(spec.type==="metrics")return {asOf:payload.asOf,metrics:data};
 if(!Array.isArray(data[spec.array])||data[spec.array].length>500||data[spec.array].some(x=>!object(x)))throw new Error("Invalid table data");
 const items=data[spec.array];
 let next=null;
 if(has(data,"nextCursor")){
   const previous=cursor(previousCursor);const candidate=cursor(data.nextCursor);
   if(BigInt(candidate)<BigInt(previous)|| (items.length>0&&candidate===previous))throw new Error("Non-advancing cursor");
   if(items.length>0)next=candidate;
 }
 return {asOf:payload.asOf,items,currency:data.currency,next,period:payload.period};
}

// Only visible fields are searchable. No unapproved response properties are exposed.
export function filterRows(key,items,query,state,currency){
 if(!has(SECTIONS,key)||!Array.isArray(items))throw new Error("Invalid rows");
 const spec=SECTIONS[key],needle=String(query).trim().toLowerCase();
 const stateField=spec.fields.find(([field])=>["status","reviewState","kind","type"].includes(field))?.[0];
 return items.filter(item=>(!state||(stateField&&item[stateField]===state))&&(!needle||
   spec.fields.some(([field,,type])=>display(item[field],type,item.currency??currency).toLowerCase().includes(needle))));
}
export function statesFor(key,items){
 if(!has(SECTIONS,key)||!Array.isArray(items))throw new Error("Invalid rows");
 const field=SECTIONS[key].fields.find(([name])=>["status","reviewState","kind","type"].includes(name))?.[0];
 return field?[...new Set(items.map(x=>x[field]).filter(x=>typeof x==="string"&&x.length>0&&x.length<=256))].sort():[];
}

export function reference(value){
 if(typeof value!=="string"||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value))throw new Error("Canonical UUID required");
 return value;
}
export function parseInquiry(kind,payload,scope,id){
 requireScope(payload,scope);
 if(object(payload)&&payload.schema==="ipn-portal-native-inquiry-v1"){
   if(!["request","review"].includes(kind)||payload.kind!==kind||payload.reference!==reference(id)||
    ![200,202].includes(payload.nativeStatus)||typeof payload.nativeBodyBase64!=="string"||
    payload.nativeBodyBase64.length>1398104)throw new Error("Invalid native inquiry");
   const bytes=Uint8Array.from(atob(payload.nativeBodyBase64),c=>c.charCodeAt(0));
   if(!bytes.length||bytes.length>1048576)throw new Error("Invalid native inquiry size");
   const data=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
   if(!object(data)||typeof data.processing!=="string"||!data.processing.length||
      (payload.nativeStatus===202)!==(data.processing==="QUEUED"))throw new Error("Invalid native inquiry state");
   payload={schema:"ipn-portal-inquiry-v1",scope:payload.scope,kind:payload.kind,reference:payload.reference,
    asOf:payload.asOf,outcome:"found",data};
 }
 if(!has(INQUIRIES,kind)||!object(payload)||payload.schema!=="ipn-portal-inquiry-v1"||payload.scope!==scope||
 payload.kind!==kind||payload.reference!==reference(id)||!validText(payload.asOf)||!Number.isFinite(Date.parse(payload.asOf))||
 !object(payload.data))throw new Error("Invalid inquiry correlation");
 // The interface reports an absent receipt or proof explicitly. Absence never maps to rejected.
 if(!["found","absent"].includes(payload.outcome))throw new Error("Invalid inquiry outcome");
 const fields=INQUIRIES[kind].fields;
 return {asOf:payload.asOf,outcome:payload.outcome,fields:payload.outcome==="found"?
 fields.map(([key,label])=>[label,display(payload.data[key])]):[]};
}

/** Present only fields allowed by the active section. Never expose raw response objects. */
export function recordDetails(key,item,currency){
 if(!has(SECTIONS,key)||!object(item)||SECTIONS[key].type==="metrics")throw new Error("Invalid record");
 return SECTIONS[key].fields.map(([field,label,type])=>[label,display(item[field],type,item.currency??currency)]);
}
export function evidenceReference(key,item){
 if(!["events","risk","settlements"].includes(key)||!object(item))return null;
 try{return reference(item.transferId);}catch{return null;}
}

export function parseReviewResult(payload,scope,transfer,grant){
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-review-v1"||payload.scope!==scope||
 payload.transferId!==reference(transfer)||payload.requestId!==reference(grant)||!["QUEUED","UNKNOWN"].includes(payload.state))
 throw new Error("Invalid review response");
 return payload.state;
}

export const GOVERNANCE=Object.freeze({
 pause:["Emergency pause",null,"Participant ID or * for whole network","Incident ticket",true],
 "disable-gateway":["Disable participant gateway",null,"Participant ID","Incident ticket",true],
 "revoke-ingress":["Revoke ingress credentials",null,"Participant ID","Incident ticket",true],
 "revoke-response":["Revoke response keys",null,"Participant ID","Incident ticket",true],
 "propose-resume":["Propose resume","Proposal UUID","Participant ID or *","Incident ticket",true],
 "propose-default":["Propose participant default","Proposal UUID","Participant ID","Incident ticket",true],
 "propose-exit":["Propose participant exit","Proposal UUID","Participant ID","Incident ticket",true],
 review:["Review immutable proposal","Proposal UUID",null,null,false],
 approve:["Approve reviewed proposal","Proposal UUID",null,"Exact reviewed digest",true],
 "recovery-begin":["Begin recovery",null,null,"Incident ticket",true],
 "recovery-propose":["Propose recovery evidence","Recovery epoch",null,"Independent evidence digest",true],
 "recovery-approve":["Approve recovery evidence","Recovery epoch",null,"Independent evidence digest",true],
 "recovery-status":["Recovery status",null,null,null,false],
 "lifecycle-status":["Participant lifecycle status",null,null,null,false],
 "fee-statement":["Fee statement","From date (YYYY-MM-DD)","To date (YYYY-MM-DD)",null,false],
 "daily-statistics":["Daily statistics","From date (YYYY-MM-DD)","To date (YYYY-MM-DD)",null,false],
 "tiered-participation":["Indirect participant report",null,null,null,false]
});
export function parseGovernanceResult(payload,scope,operation,id){
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-governance-v1"||payload.operation!==operation||payload.requestId!==reference(id)||
 !["READ","COMMITTED","UNKNOWN"].includes(payload.state)||typeof payload.outputBase64!=="string"||payload.outputBase64.length>350000||
 (payload.state==="COMMITTED"&&!GOVERNANCE[operation][4])||(payload.state==="READ"&&GOVERNANCE[operation][4]))throw new Error("Invalid governance result");
 return {state:payload.state,output:new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.outputBase64),c=>c.charCodeAt(0)))};
}

export const REPORT_COLUMNS=Object.freeze({
 "daily-statistics":["day","submitted","settled","rejected","in_flight","settled_value","median_settle_ms","p95_settle_ms","participants_active"],
 "fee-statement":["participant","day","payments","fees"],
 "tiered-participation":["sponsor","active_indirect","ended_indirect"]
});
export function parseReport(raw,operation){
 const columns=REPORT_COLUMNS[operation],p=JSON.parse(raw);
 if(!columns||!object(p)||p.schema!=="ipn-structured-report-v1"||p.operation!==operation||
 !Number.isFinite(Date.parse(p.asOf))||!Array.isArray(p.columns)||p.columns.length!==columns.length||
 p.columns.some((c,i)=>c!==columns[i])||!Array.isArray(p.rows)||p.rows.length>10000||
 p.rows.some(row=>!Array.isArray(row)||row.length!==columns.length||row.some(v=>v!==null&&(typeof v!=="string"||!/^[A-Za-z0-9_.:-]{1,128}$/.test(v)))))throw new Error("Invalid structured report");
 return {columns:[...columns],rows:p.rows,asOf:p.asOf};
}
