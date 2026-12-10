// UI schema and validation only. No financial data, credentials or deployment URLs.
export const VIEWS = Object.freeze({
 platform:{title:"Platform payouts",description:"Monitor authorized payouts, batches, FX quotes and webhook delivery evidence.",sections:[]},
 registrar:{title:"Institutional onboarding",description:"Verify a public credential proof against an independently issued challenge.",sections:[]},
 participant:{title:"Institution overview",description:"Monitor your institution's authorized transactions, liquidity and risk alerts.",sections:["liquidity","events","risk","liquidityAlerts","directory","statements","certificates"]},
 operator:{title:"Network operations",description:"Monitor network health, participants and authorized operational evidence.",sections:["network","durableTelemetry","participants","settlements","incidents","governance","reconciliation","certificates"]},
 oversight:{title:"Regulatory oversight",description:"Review authorized financial, governance and reconciliation evidence.",sections:["network","statistics","reconciliation","governance","incidents"]},
 developer:{title:"Developer integration",description:"Review the native Java client contract and independently authenticated connection diagnostics.",sections:["api","certification"]}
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
 incidents:{title:"Published security incident page",array:"incidents",fields:[["sequence","Through sequence"],["participant","Scope"],["hardCount","Hard signals"],["softCount","Soft signals"],["action","Recorded action"],["raisedAt","Raised"],["anchor","Event anchor"]]},
 governance:{title:"Governance evidence",array:"proposals",fields:[["id","Reference"],["scope","Scope"],["action","Action"],["status","State"],["createdAt","Created"]]},
 reconciliation:{title:"Reconciliation evidence",array:"checks",fields:[["check","Check"],["status","Result"],["asOf","As of"],["detail","Detail"]]},
 statistics:{title:"Published daily network statistics",array:"statistics",fields:[["day","Business day"],["submitted","Submitted"],["settled","Settled"],["rejected","Rejected"],["in_flight","In flight"],["settled_value","Settled value"],["median_settle_ms","Median settlement (ms)"],["p95_settle_ms","p95 settlement (ms)"],["participants_active","Active senders"]]},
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
 review:{title:"Fraud review receipt lookup",parameter:"requestId",description:"Check the sending bank's recorded review request. Acceptance does not mean settlement.",fields:[["processing","Processing"]]},
 claimResult:{title:"Claim request result",parameter:"requestId",description:"Enter the original institutional lookup, redemption or credit submission UUID. No customer identifiers or proof material are needed here.",fields:[]},
 claimLocalDispatch:{title:"Local payout dispatch evidence",parameter:"attemptId",description:"Check the original same-institution redemption attempt. Read-only evidence, never an instruction to post or retry a customer credit.",fields:[]},
 claimStatus:{title:"National ID redemption status",parameter:"attemptId",description:"Enter the original redemption attempt UUID, not the National ID number or claim UUID. Only the funding sponsor or receiving institution can retrieve a matching attempt. Never retry or release funds based on an uncertain outcome.",fields:[]}
});
export const DEFAULT_REQUEST_TIMEOUT_MS=15000;
export const DEFAULT_LIMITS=Object.freeze({
 maxReplyBytes:2*1024*1024,
 maxUploadBytes:32768,
 maxNativeBodyBytes:1048576,
 maxEnvelopeBase64Bytes:350000,
 maxDurableEnvelopeBytes:16384,
 maxClaimStatusBytes:16384,
 maxTableRows:500,
 maxReportRows:10000,
 maxBatchItems:100,
 maxClaimLookupItems:100,
 maxIncidentPageSize:100,
 maxTelemetrySources:64,
 maxTelemetryReceipts:16,
 maxClearingLanes:62,
 minReceiptWindowSeconds:10,
 maxReceiptWindowSeconds:3600,
 minDurableIntervalMs:1000,
 maxDurableIntervalMs:3600000,
 maxDurableRowCap:100000
});
const LIMIT_BOUNDS=Object.freeze({
 maxReplyBytes:[65536,33554432],
 maxUploadBytes:[1024,1048576],
 maxNativeBodyBytes:[4096,16777216],
 maxEnvelopeBase64Bytes:[16384,33554432],
 maxDurableEnvelopeBytes:[4096,1048576],
 maxClaimStatusBytes:[4096,1048576],
 maxTableRows:[1,10000],
 maxReportRows:[10,100000],
 maxBatchItems:[1,1000],
 maxClaimLookupItems:[1,1000],
 maxIncidentPageSize:[1,1000],
 maxTelemetrySources:[1,1024],
 maxTelemetryReceipts:[1,64],
 maxClearingLanes:[1,1024],
 minReceiptWindowSeconds:[1,3600],
 maxReceiptWindowSeconds:[10,86400],
 minDurableIntervalMs:[100,60000],
 maxDurableIntervalMs:[1000,3600000],
 maxDurableRowCap:[1,1000000]
});
const INSTITUTION_LABELS=Object.freeze({
 BANK:"Bank",
 EMI:"Electronic money issuer",
 PSP:"Payment service provider",
 OTHER:"Other institution"
});
export const DEFAULT_INSTITUTION_TYPES=Object.freeze([
 Object.freeze({code:"BANK",label:"Bank"}),
 Object.freeze({code:"EMI",label:"Electronic money issuer"}),
 Object.freeze({code:"PSP",label:"Payment service provider"}),
 Object.freeze({code:"OTHER",label:"Other institution"})
]);
export const PAYOUT_PURPOSES=Object.freeze(["REMITTANCE","CREATOR_EARNINGS","FREELANCER_EARNINGS","SALARY","MERCHANT_SETTLEMENT","GOVERNMENT_DISBURSEMENT","OTHER_APPROVED_PAYOUT"]);
export const DEFAULT_CONFIG=Object.freeze({
 settlementCurrency:"GHS",
 identitySchemeLabel:"National ID",
 requestTimeoutMs:DEFAULT_REQUEST_TIMEOUT_MS,
 telemetryMode:"metrics",
 limits:DEFAULT_LIMITS,
 taxonomies:Object.freeze({institutionTypes:DEFAULT_INSTITUTION_TYPES,payoutPurposes:PAYOUT_PURPOSES})
});
function resolveConfig(config){
 if(!config)return DEFAULT_CONFIG;
 if(typeof config==="string"){
  if(!/^[A-Z]{3}$/.test(config))throw new Error("Invalid settlement currency");
  return {...DEFAULT_CONFIG,settlementCurrency:config};
 }
 const settlementCurrency=config.settlementCurrency??DEFAULT_CONFIG.settlementCurrency;
 if(typeof settlementCurrency!=="string"||!/^[A-Z]{3}$/.test(settlementCurrency))throw new Error("Invalid settlement currency");
 const identitySchemeLabel=config.identitySchemeLabel??DEFAULT_CONFIG.identitySchemeLabel;
 const limits=config.limits?{...DEFAULT_LIMITS,...config.limits}:DEFAULT_LIMITS;
 const taxonomies=config.taxonomies?{
  institutionTypes:config.taxonomies.institutionTypes??DEFAULT_INSTITUTION_TYPES,
  payoutPurposes:config.taxonomies.payoutPurposes??PAYOUT_PURPOSES
 }:DEFAULT_CONFIG.taxonomies;
 return {settlementCurrency,identitySchemeLabel,limits,taxonomies};
}
export function sectionFields(key,currency){
 if(!has(SECTIONS,key))throw new Error("Invalid section");
 if(key==="statistics"&&typeof currency==="string"&&/^[A-Z]{3}$/.test(currency)){
  return SECTIONS[key].fields.map(([field,label,type])=>field==="settled_value"?[field,"Settled value ("+currency+")",type]:[field,label,type]);
 }
 return SECTIONS[key].fields;
}
export function inquirySpec(kind,identitySchemeLabel=DEFAULT_CONFIG.identitySchemeLabel){
 if(!has(INQUIRIES,kind))throw new Error("Unknown inquiry");
 if(kind!=="claimStatus")return INQUIRIES[kind];
 const label=typeof identitySchemeLabel==="string"&&/^[ -~]{1,64}$/.test(identitySchemeLabel)?identitySchemeLabel:DEFAULT_CONFIG.identitySchemeLabel;
 return {
  ...INQUIRIES.claimStatus,
  title:label+" redemption status",
  description:"Enter the original redemption attempt UUID, not the "+label+" number or claim UUID. Only the funding sponsor or receiving institution can retrieve a matching attempt. Never retry or release funds based on an uncertain outcome."
 };
}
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
     if(!((["review","claimSubmit"].includes(key)&&value.views.includes("participant"))||(key==="governance"&&value.views.includes("operator"))||(key==="developerCheck"&&value.views.length===1&&value.views[0]==="developer")||(["platformStatus","platformFxRequest"].includes(key)&&value.views.length===1&&value.views[0]==="platform")||(["onboarding","onboardingCase","onboardingCompliance","onboardingTracking"].includes(key)&&value.views.length===1&&value.views[0]==="registrar")))throw new Error("Unknown action");
     actions[key]=sameOriginPath(path,base).pathname;
   }
 }
 if(["platformStatus","platformFxRequest"].filter(k=>actions[k]).length>1)throw new Error("Separate platform intake and monitoring roles required");
 if(has(value,"governanceOperations")){
   if(!actions.governance||!Array.isArray(value.governanceOperations)||new Set(value.governanceOperations).size!==value.governanceOperations.length||
      value.governanceOperations.some(op=>!has(GOVERNANCE,op)))throw new Error("Invalid governance permissions");
   governanceOperations.push(...value.governanceOperations);
 }
 const registrarRole=value.registrarRole??null;
 if(registrarRole!==null&&(!["onboarding.verify","onboarding.maker","onboarding.checker"].includes(registrarRole)||value.views.length!==1||value.views[0]!=="registrar"))throw new Error("Invalid registrar role");
 if(actions.onboardingCompliance&&!registrarRole)throw new Error("Missing registrar role");
 let settlementCurrency=DEFAULT_CONFIG.settlementCurrency;
 if(has(value,"settlementCurrency")){
  if(typeof value.settlementCurrency!=="string"||!/^[A-Z]{3}$/.test(value.settlementCurrency))throw new Error("Invalid settlement currency");
  settlementCurrency=value.settlementCurrency;
 }
 let identitySchemeLabel=DEFAULT_CONFIG.identitySchemeLabel;
 if(has(value,"identitySchemeLabel")){
  if(typeof value.identitySchemeLabel!=="string"||!/^[ -~]{1,64}$/.test(value.identitySchemeLabel))throw new Error("Invalid identity scheme label");
  identitySchemeLabel=value.identitySchemeLabel;
 }
 let requestTimeoutMs=DEFAULT_REQUEST_TIMEOUT_MS;
 if(has(value,"requestTimeoutMs")){
  if(!Number.isSafeInteger(value.requestTimeoutMs)||value.requestTimeoutMs<1000||value.requestTimeoutMs>180000)throw new Error("Invalid request timeout");
  requestTimeoutMs=value.requestTimeoutMs;
 }
 let telemetryMode=endpoints.operator?.network==="/read/network-telemetry"?"signed":"metrics";
 if(has(value,"telemetryMode")){
  if(value.telemetryMode!=="signed"&&value.telemetryMode!=="metrics")throw new Error("Invalid telemetry mode");
  telemetryMode=value.telemetryMode;
 }
 const limits={...DEFAULT_LIMITS};
 if(has(value,"limits")){
  if(!object(value.limits))throw new Error("Invalid session limits");
  for(const [k,v] of Object.entries(value.limits)){
   if(!has(LIMIT_BOUNDS,k))throw new Error("Unknown session limit");
   const [min,max]=LIMIT_BOUNDS[k];
   if(!Number.isSafeInteger(v)||v<min||v>max)throw new Error("Invalid session limit value");
   limits[k]=v;
  }
  if(limits.minReceiptWindowSeconds>limits.maxReceiptWindowSeconds||limits.minDurableIntervalMs>limits.maxDurableIntervalMs)throw new Error("Invalid session limit range");
 }
 let institutionTypes=DEFAULT_INSTITUTION_TYPES;
 let payoutPurposes=PAYOUT_PURPOSES;
 if(has(value,"taxonomies")){
  if(!object(value.taxonomies))throw new Error("Invalid session taxonomies");
  for(const k of Object.keys(value.taxonomies))if(k!=="institutionTypes"&&k!=="payoutPurposes")throw new Error("Unknown session taxonomy");
  if(has(value.taxonomies,"institutionTypes")){
   const list=value.taxonomies.institutionTypes;
   if(!Array.isArray(list)||list.length<1||list.length>32)throw new Error("Invalid institution types");
   const seenCodes=new Set();
   institutionTypes=Object.freeze(list.map(entry=>{
    let code,label;
    if(typeof entry==="string"){code=entry;label=INSTITUTION_LABELS[entry]??entry;}
    else if(object(entry)){code=entry.code;label=entry.label;}
    else throw new Error("Invalid institution type entry");
    if(typeof code!=="string"||!/^[A-Z][A-Z0-9_]{0,31}$/.test(code)||typeof label!=="string"||!/^[ -~]{1,64}$/.test(label)||seenCodes.has(code))throw new Error("Invalid institution type");
    seenCodes.add(code);
    return Object.freeze({code,label});
   }));
  }
  if(has(value.taxonomies,"payoutPurposes")){
   const list=value.taxonomies.payoutPurposes;
   if(!Array.isArray(list)||list.length<1||list.length>64||new Set(list).size!==list.length||
      list.some(p=>typeof p!=="string"||!/^[A-Z][A-Z0-9_]{0,63}$/.test(p)))throw new Error("Invalid payout purposes");
   payoutPurposes=Object.freeze([...list]);
  }
 }
 return {identity:{displayName:value.identity.displayName,scope:value.identity.scope},environment:value.environment,views:[...value.views],endpoints,workflows,inquiries,actions,governanceOperations,registrarRole,
  settlementCurrency,identitySchemeLabel,requestTimeoutMs,telemetryMode,limits:Object.freeze(limits),taxonomies:Object.freeze({institutionTypes,payoutPurposes})};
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
function decodeNative(key,payload,previousCursor,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 const maxBytes=cfg.limits.maxNativeBodyBytes,maxB64=Math.ceil(maxBytes/3)*4;
 if(!NATIVE_SECTIONS.has(key)||payload.section!==key||payload.cursor!==cursor(previousCursor)||
 typeof payload.nativeBodyBase64!=="string"||payload.nativeBodyBase64.length>maxB64)throw new Error("Invalid native read correlation");
 const bytes=Uint8Array.from(atob(payload.nativeBodyBase64),c=>c.charCodeAt(0));
 if(!bytes.length||bytes.length>maxBytes)throw new Error("Invalid native read size");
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
export function parseSection(key,payload,scope,previousCursor="0",config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(payload,scope);
 if(object(payload)&&payload.schema==="ipn-portal-native-read-v1")payload=decodeNative(key,payload,previousCursor,cfg);
 if(object(payload)&&payload.schema==="ipn-portal-observation-v1")payload=decodeObservation(key,payload,previousCursor,cfg);
 if(object(payload)&&payload.schema==="ipn-portal-publication-v1"){
   if(key!=="statistics"||previousCursor!=="0"||typeof payload.reportBase64!=="string"||payload.reportBase64.length>cfg.limits.maxEnvelopeBase64Bytes)throw new Error("Invalid publication");
   const report=parseReport(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.reportBase64),c=>c.charCodeAt(0))),"daily-statistics",cfg);
   if(!/^\d{4}-\d{2}-\d{2}$/.test(payload.from)||!/^\d{4}-\d{2}-\d{2}$/.test(payload.to)||payload.from>payload.to||report.rows.some(r=>r[0]<payload.from||r[0]>payload.to))throw new Error("Invalid publication period");
   payload={schema:"ipn-portal-data-v1",scope:payload.scope,asOf:payload.asOf,period:{from:payload.from,to:payload.to},data:{statistics:report.rows.map(r=>Object.fromEntries(report.columns.map((c,i)=>[c,r[i]])))}};
 }
 if(!has(SECTIONS,key)||!object(payload)||payload.schema!=="ipn-portal-data-v1"||payload.scope!==scope||
 !validText(payload.asOf)||!Number.isFinite(Date.parse(payload.asOf))||!object(payload.data))throw new Error("Invalid or out-of-scope data");
 const spec=SECTIONS[key],data=payload.data;
 if(spec.type==="metrics")return {asOf:payload.asOf,metrics:data,currency:data.currency??cfg.settlementCurrency};
 if(!Array.isArray(data[spec.array])||data[spec.array].length>cfg.limits.maxTableRows||data[spec.array].some(x=>!object(x)))throw new Error("Invalid table data");
 const items=data[spec.array];
 let next=null;
 if(has(data,"nextCursor")){
   const previous=cursor(previousCursor);const candidate=cursor(data.nextCursor);
   if(BigInt(candidate)<BigInt(previous)|| (items.length>0&&candidate===previous))throw new Error("Non-advancing cursor");
   if(items.length>0)next=candidate;
 }
 return {asOf:payload.asOf,items,currency:data.currency??cfg.settlementCurrency,next,period:payload.period,observationNote:payload.observationNote};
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
export function parseInquiry(kind,payload,scope,id,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(payload,scope);
 if(object(payload)&&payload.schema==="ipn-portal-native-inquiry-v1"){
   if(kind==="claimStatus")return parseClaimStatus(payload,scope,id,cfg);
   if(kind==="claimResult")throw new Error("Unredacted native claim result refused");
   const maxBytes=cfg.limits.maxNativeBodyBytes,maxB64=Math.ceil(maxBytes/3)*4;
   if(!["request","review"].includes(kind)||payload.kind!==kind||payload.reference!==reference(id)||
    ![200,202].includes(payload.nativeStatus)||typeof payload.nativeBodyBase64!=="string"||
    payload.nativeBodyBase64.length>maxB64)throw new Error("Invalid native inquiry");
   const bytes=Uint8Array.from(atob(payload.nativeBodyBase64),c=>c.charCodeAt(0));
   if(!bytes.length||bytes.length>maxBytes)throw new Error("Invalid native inquiry size");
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
 if(kind==="claimStatus"&&payload.outcome!=="absent")throw new Error("Claim status requires a verified native response");
 if(kind==="claimResult"&&payload.outcome==="found")return parseClaimResult(payload,scope,id,cfg);
 if(kind==="claimLocalDispatch"&&payload.outcome==="found")return parseLocalDispatch(payload,id,cfg);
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
 "propose-fee":["Propose fee tariff change","Proposal UUID","Fee setting (KEY:VALUE, e.g. scheme_fee_fixed_ghs:0.50)","Change ticket",true],
 review:["Review immutable proposal","Proposal UUID",null,null,false],
 approve:["Approve reviewed proposal","Proposal UUID",null,"Exact reviewed digest",true],
 "recovery-begin":["Begin recovery",null,null,"Incident ticket",true],
 "recovery-propose":["Propose recovery evidence","Recovery epoch",null,"Independent evidence digest",true],
 "recovery-approve":["Approve recovery evidence","Recovery epoch",null,"Independent evidence digest",true],
 "recovery-status":["Recovery status",null,null,null,false],
 "lifecycle-status":["Participant lifecycle status",null,null,null,false],
 "fee-schedule":["Current fee tariff",null,null,null,false],
 "fee-statement":["Fee statement","From date (YYYY-MM-DD)","To date (YYYY-MM-DD)",null,false],
 "daily-statistics":["Daily statistics","From date (YYYY-MM-DD)","To date (YYYY-MM-DD)",null,false],
 "tiered-participation":["Indirect participant report",null,null,null,false]
});
export function parseGovernanceResult(payload,scope,operation,id,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-governance-v1"||payload.operation!==operation||payload.requestId!==reference(id)||
 !["READ","COMMITTED","UNKNOWN"].includes(payload.state)||typeof payload.outputBase64!=="string"||payload.outputBase64.length>cfg.limits.maxEnvelopeBase64Bytes||
 (payload.state==="COMMITTED"&&!GOVERNANCE[operation][4])||(payload.state==="READ"&&GOVERNANCE[operation][4]))throw new Error("Invalid governance result");
 return {state:payload.state,output:new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.outputBase64),c=>c.charCodeAt(0)))};
}

export const REPORT_COLUMNS=Object.freeze({
 "daily-statistics":["day","submitted","settled","rejected","in_flight","settled_value","median_settle_ms","p95_settle_ms","participants_active"],
 "fee-schedule":["key","value","unit","min_value","max_value"],
 "fee-statement":["participant","day","payments","fees"],
 "tiered-participation":["sponsor","active_indirect","ended_indirect"]
});
export function parseReport(raw,operation,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 const columns=REPORT_COLUMNS[operation],p=JSON.parse(raw);
 if(!columns||!object(p)||p.schema!=="ipn-structured-report-v1"||p.operation!==operation||
 !Number.isFinite(Date.parse(p.asOf))||!Array.isArray(p.columns)||p.columns.length!==columns.length||
 p.columns.some((c,i)=>c!==columns[i])||!Array.isArray(p.rows)||p.rows.length>cfg.limits.maxReportRows||
 p.rows.some(row=>!Array.isArray(row)||row.length!==columns.length||row.some(v=>v!==null&&(typeof v!=="string"||!/^[A-Za-z0-9_.:-]{1,128}$/.test(v)))))throw new Error("Invalid structured report");
 return {columns:[...columns],rows:p.rows,asOf:p.asOf};
}

function decodeObservation(key,p,previous,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 if(!["reconciliation","incidents"].includes(key)||p.section!==key||previous!=="0"||
 typeof p.dataBase64!=="string"||p.dataBase64.length>cfg.limits.maxEnvelopeBase64Bytes||!Number.isFinite(Date.parse(p.asOf)))throw new Error("Invalid observation");
 const raw=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(p.dataBase64),c=>c.charCodeAt(0))));
 if(!object(raw))throw new Error("Invalid observation data");
 const count=v=>{if(typeof v!=="string")throw new Error("Observation count");return cursor(v);};
 const hash=v=>typeof v==="string"&&/^[0-9a-f]{64}$/.test(v);
 let data;
 if(key==="reconciliation"){
  if(raw.schema!=="ipn-witness-observation-v1"||!hash(raw.head)||!hash(raw.fundingsDigest)||
   typeof raw.shards!=="string"||!/^(?:[0-9]{1,2}:[0-9]{1,19}:[0-9a-f]{64};?)*$/.test(raw.shards)||
   !Array.isArray(raw.alarms)||raw.alarms.length>cfg.limits.maxIncidentPageSize)throw new Error("Invalid witness evidence");
  const alarms=count(raw.alarmCount),seen=count(raw.statementsSeen),matched=count(raw.statementsMatched);
  count(raw.sequence);count(raw.fundings);
  if(BigInt(matched)>BigInt(seen)||(matched==="0")!==(raw.latestMatchedStatement===null)||
    (matched!=="0"&&!Number.isFinite(Date.parse(raw.latestMatchedStatement))))throw new Error("Invalid coverage");
  let total=0n;const kinds=new Set();
  for(const a of raw.alarms){if(!object(a)||typeof a.kind!=="string"||!/^[A-Z_]{1,64}$/.test(a.kind)||kinds.has(a.kind))throw new Error("Invalid alarm");kinds.add(a.kind);total+=BigInt(count(a.count));}
  if(total!==BigInt(alarms))throw new Error("Invalid alarm total");
  data={checks:[
   {check:"Independent witness pass",status:alarms==="0"?"No alarms observed":"Alarms observed",asOf:p.asOf,detail:alarms+" alarms; not a guarantee of complete RTGS coverage"},
   {check:"Settlement account statements",status:seen==="0"?"No statements":matched===seen?"Examined statements matched":"Unmatched statements",asOf:raw.latestMatchedStatement,detail:matched+" of "+seen+" matched; latest matching statement time is shown, not current balance"},
   {check:"Journal shard 0",status:"Observed checkpoint",asOf:p.asOf,detail:"Sequence "+raw.sequence+" · "+raw.head},
   {check:"Funding history",status:"Observed checkpoint",asOf:p.asOf,detail:raw.fundings+" entries · "+raw.fundingsDigest},
   ...raw.alarms.map(a=>({check:a.kind,status:"Alarm",asOf:p.asOf,detail:a.count+" observed"}))
  ]};
 }else{
  if(raw.schema!=="ipn-incident-observation-v1"||typeof raw.participant!=="string"||!/^[A-Z0-9][A-Z0-9-]{0,31}$/.test(raw.participant)||
   !Array.isArray(raw.incidents)||raw.incidents.length>cfg.limits.maxIncidentPageSize||raw.pageFull!==(raw.incidents.length===cfg.limits.maxIncidentPageSize))throw new Error("Invalid incident page");
  let last=count(raw.after);
  for(const row of raw.incidents){
   if(!object(row)||row.participant!==raw.participant||BigInt(count(row.sequence))<=BigInt(last)||
    !["ALERT","SCOPED_PAUSE","ALREADY_PAUSED"].includes(row.action)||!hash(row.anchor)||!Number.isFinite(Date.parse(row.raisedAt)))throw new Error("Invalid incident");
   count(row.hardCount);count(row.softCount);last=row.sequence;
  }
  if(count(raw.through)!==last)throw new Error("Invalid incident cursor");
  data={incidents:raw.incidents};
 }
 return {schema:"ipn-portal-data-v1",scope:p.scope,asOf:p.asOf,data,observationNote:key==="incidents"?("Participant "+raw.participant+" · after "+raw.after+" through "+raw.through+(raw.pageFull?" · full page, more may exist":" · bounded historical page")):undefined};
}

/** Proof result is only a scoped, correlated observation, not approval or activation. */
export function parseOnboardingResult(payload,scope,id,digest){
 requireScope(payload,scope);
 const hex=v=>typeof v==="string"&&/^[0-9a-f]{64}$/.test(v);
 const time=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(payload)||payload.schema!=="ipn-portal-onboarding-v1"||payload.scope!==scope||
    payload.challengeId!==reference(id)||payload.outcome!=="PROOF_VERIFIED"||!hex(digest)||payload.digest!==digest||
    !hex(payload.certificateFingerprint)||!time(payload.asOf)||!time(payload.validFrom)||!time(payload.validUntil)||
    Date.parse(payload.validFrom)>Date.parse(payload.asOf)||Date.parse(payload.validUntil)<=Date.parse(payload.asOf)||
    typeof payload.participant!=="string"||!/^[A-Za-z0-9._-]{1,128}$/.test(payload.participant)||
    typeof payload.keyId!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(payload.keyId)||
    typeof payload.ticket!=="string"||!/^[A-Za-z0-9._-]{1,128}$/.test(payload.ticket))throw new Error("Invalid onboarding evidence");
 return [["Participant",payload.participant],["Key ID",payload.keyId],["Approved ticket reference",payload.ticket],
 ["Request SHA-256",payload.digest],["Declared TLS certificate fingerprint",payload.certificateFingerprint],
 ["Valid from",payload.validFrom],["Valid until",payload.validUntil],["Verified at",payload.asOf]];
}

export function caseSubmission(id,participant,category,registration,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 if(typeof participant!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(participant)||
    !cfg.taxonomies.institutionTypes.some(t=>t.code===category)||
    typeof registration!=="string"||!/^[A-Za-z0-9._/-]{1,100}$/.test(registration))throw new Error("Invalid institutional identifiers");
 return ["submit",reference(id),participant,category,registration].join("|");
}
export function parseCaseResult(payload,scope,id,expected=null,config=DEFAULT_CONFIG){
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-case-v1"||payload.scope!==scope||
    payload.reference!==reference(id)||payload.state!=="INTAKE_RECORDED"||
    typeof payload.recordedAt!=="string"||payload.recordedAt.length>40||!Number.isFinite(Date.parse(payload.recordedAt)))throw new Error("Invalid case receipt");
 const actual=caseSubmission(payload.reference,payload.participant,payload.category,payload.registration,config);
 if(expected!==null&&actual!==expected)throw new Error("Case receipt does not match submission");
 return [["Case reference",payload.reference],["Proposed participant ID",payload.participant],["Institution type",payload.category],
 ["Corporate registration reference",payload.registration],["Recorded at",payload.recordedAt],["Status","Intake recorded — no eligibility or approval decision"]];
}

export function parseCompliance(payload,scope,id){
 requireScope(payload,scope);
 const hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
 if(!object(payload)||payload.schema!=="ipn-portal-compliance-v1"||payload.scope!==scope||
    payload.reference!==reference(id)||!hex(payload.caseDigest))throw new Error("Invalid compliance record");
 function entry(e,decisions){
  if(e===null)return null;
  if(!object(e)||!hex(e.digest)||!hex(e.proofDigest)||!decisions.includes(e.decision)||
    typeof e.evidence!=="string"||!/^[A-Za-z0-9._/-]{1,128}$/.test(e.evidence)||
    typeof e.staff!=="string"||!/^[A-Za-z0-9._@-]{1,100}$/.test(e.staff)||
    typeof e.recordedAt!=="string"||!Number.isFinite(Date.parse(e.recordedAt)))throw new Error("Invalid review entry");
  return {digest:e.digest,proofDigest:e.proofDigest,evidence:e.evidence,decision:e.decision,staff:e.staff,recordedAt:e.recordedAt};
 }
 const maker=entry(payload.maker,["RECOMMEND","DECLINE"]),checker=entry(payload.checker,["CONCUR","RETURN"]);
 if(checker&&(!maker||checker.staff.toLowerCase()===maker.staff.toLowerCase()||checker.proofDigest!==maker.proofDigest||
    checker.evidence!==maker.evidence||Date.parse(checker.recordedAt)<Date.parse(maker.recordedAt)))throw new Error("Inconsistent review");
 return {caseDigest:payload.caseDigest,maker,checker};
}

export function parseHandoff(payload,scope,id,reviewed){
 requireScope(payload,scope);
 const time=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(payload)||payload.schema!=="ipn-portal-handoff-v1"||payload.scope!==scope||payload.reference!==reference(id)||
    payload.state!==(reviewed?"REVIEW_MATCHED":"PROOF_VERIFIED")||
    typeof payload.proofDigest!=="string"||!/^[a-f0-9]{64}$/.test(payload.proofDigest)||
    typeof payload.participant!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(payload.participant)||
    typeof payload.keyId!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(payload.keyId)||
    !time(payload.asOf)||!time(payload.challengeExpires)||!time(payload.validUntil)||
    Date.parse(payload.challengeExpires)<=Date.parse(payload.asOf)||Date.parse(payload.validUntil)<=Date.parse(payload.asOf))throw new Error("Invalid handoff evidence");
 reference(payload.challengeId);
 return {digest:payload.proofDigest,fields:[["Participant",payload.participant],["Key ID",payload.keyId],
 ["Challenge",payload.challengeId],["Verified request SHA-256",payload.proofDigest],["Challenge expires",payload.challengeExpires],
 ["Credential valid until",payload.validUntil],["Verified at",payload.asOf]]};
}

export function parseTracking(payload,scope,id,kind){
 requireScope(payload,scope);
 const time=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!["attestation","lifecycle"].includes(kind)||!object(payload)||payload.scope!==scope||payload.reference!==reference(id)||
    typeof payload.participant!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(payload.participant)||!time(payload.asOf))throw new Error("Invalid tracking evidence");
 const fields=[["Participant",payload.participant],["Observed at",payload.asOf]];
 if(kind==="lifecycle"){
  if(payload.schema!=="ipn-portal-lifecycle-status-v1"||typeof payload.registryState!=="string"||!/^[A-Z][A-Z0-9_]{0,63}$/.test(payload.registryState))throw new Error("Invalid registry evidence");
  return [...fields,["Reported registry state",payload.registryState]];
 }
 const idOk=v=>typeof v==="string"&&/^[A-Za-z0-9._-]{1,64}$/.test(v);
 if(payload.schema!=="ipn-portal-attestation-status-v1"||!idOk(payload.keyId)||!idOk(payload.authorityKeyId)||
    typeof payload.proofDigest!=="string"||!/^[a-f0-9]{64}$/.test(payload.proofDigest)||
    !time(payload.validFrom)||!time(payload.validUntil)||Date.parse(payload.validFrom)>=Date.parse(payload.validUntil))throw new Error("Invalid attestation");
 const state=Date.parse(payload.asOf)<Date.parse(payload.validFrom)?"NOT_YET_VALID":Date.parse(payload.asOf)<Date.parse(payload.validUntil)?"VALID_INTERVAL":"EXPIRED";
 if(payload.intervalState!==state)throw new Error("Attestation interval mismatch");
 return [...fields,["Credential key",payload.keyId],["Scheme authority key",payload.authorityKeyId],["Reviewed request digest",payload.proofDigest],
 ["Valid from",payload.validFrom],["Valid until",payload.validUntil],["Validity interval",state]];
}

export function parseDeveloperCheck(payload,scope,id,kind){
 requireScope(payload,scope);
 const identifier=v=>typeof v==="string"&&/^[A-Za-z0-9._-]{1,128}$/.test(v);
 const time=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(payload)||payload.schema!=="ipn-developer-check-v1"||payload.scope!==scope||
    payload.reference!==reference(id)||payload.kind!==kind||
    !identifier(payload.participant)||!identifier(payload.configuredIngressKey)||!time(payload.asOf))throw new Error("Invalid developer check");
 const fields=[["Participant",payload.participant],["Configured ingress key",payload.configuredIngressKey],["Checked at",payload.asOf]];
 if(kind==="connection"){
  if(payload.outcome!=="VERIFIED_DIRECTORY_RESPONSE")throw new Error("Unverified diagnostic");
  return [...fields,["Result","Signed directory response verified by connector"]];
 }
 if(kind!=="credentials"||!identifier(payload.responseKeyId)||!time(payload.validFrom)||!time(payload.validUntil)||
    Date.parse(payload.validFrom)>=Date.parse(payload.validUntil))throw new Error("Invalid credential metadata");
 const interval=Date.parse(payload.asOf)<Date.parse(payload.validFrom)?"NOT_YET_VALID":Date.parse(payload.asOf)<Date.parse(payload.validUntil)?"VALID_INTERVAL":"EXPIRED";
 if(payload.pinState!=="REVOKED_IN_LOCAL_PIN"&&payload.pinState!==interval)throw new Error("Invalid pin state");
 return [...fields,["Configured response key",payload.responseKeyId],["Valid from",payload.validFrom],["Valid until",payload.validUntil],["Local pin state",payload.pinState]];
}

export const INTEGRATION_CHECKS=Object.freeze(["authentication","signatures","replay","payment-lifecycle","finality","reconciliation","fault-recovery"]);
export function parseIntegrationEvidence(payload,scope){
 requireScope(payload,scope);
 const hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
 if(!object(payload)||payload.schema!=="ipn-integration-evidence-v1"||payload.scope!==scope||
    typeof payload.participant!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(payload.participant)||
    typeof payload.testNetwork!=="string"||!/^[a-z0-9][a-z0-9-]{0,62}$/.test(payload.testNetwork)||
    typeof payload.build!=="string"||!/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(payload.build)||
    typeof payload.issuer!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(payload.issuer)||
    typeof payload.publishedAt!=="string"||!Number.isFinite(Date.parse(payload.publishedAt))||
    !Array.isArray(payload.checks)||payload.checks.length!==INTEGRATION_CHECKS.length)throw new Error("Invalid integration evidence");
 reference(payload.run);
 const checks=payload.checks.map((r,i)=>{
   if(!object(r)||r.check!==INTEGRATION_CHECKS[i]||!hex(r.sha256)||
      ![r.tests,r.failures,r.errors,r.skipped].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=10000)||
      r.tests===0||r.failures+r.errors+r.skipped>r.tests)throw new Error("Invalid test evidence");
   return {check:r.check,sha256:r.sha256,tests:r.tests,failures:r.failures,errors:r.errors,skipped:r.skipped,
    result:r.failures+r.errors>0?"FAILURES_REPORTED":r.skipped>0?"SKIPS_REPORTED":"NO_FAILURES_REPORTED"};
 });
 return {participant:payload.participant,testNetwork:payload.testNetwork,build:payload.build,run:payload.run,issuer:payload.issuer,publishedAt:payload.publishedAt,checks};
}

export function parseNetworkTelemetry(payload,scope,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-observation-v1"||payload.section!=="network-telemetry"||
    !Number.isFinite(Date.parse(payload.asOf))||typeof payload.dataBase64!=="string"||payload.dataBase64.length>cfg.limits.maxEnvelopeBase64Bytes)throw new Error("Invalid telemetry envelope");
 const raw=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.dataBase64),c=>c.charCodeAt(0))));
 const timestamp=v=>typeof v==="string"&&Number.isFinite(Date.parse(v));
 const integer=v=>typeof v==="string"&&/^(0|[1-9][0-9]{0,18})$/.test(v)&&BigInt(v)<=9223372036854775807n;
 if(!object(raw)||raw.schema!=="ipn-network-telemetry-v1"||!timestamp(raw.startedAt)||Date.parse(raw.startedAt)>Date.parse(payload.asOf)||
    !Array.isArray(raw.sources)||raw.sources.length<1||raw.sources.length>cfg.limits.maxTelemetrySources)throw new Error("Invalid telemetry payload");
 const seen=new Set();
 const formatMs=(le,scale)=>Number((Number(le)*scale).toFixed(3));
 function percentile(buckets,total,p,scale=1000){
  if(total===0n)return "Unavailable (no samples)";
  const rank=(total*BigInt(p)+999n)/1000n;
  const found=buckets.find(b=>BigInt(b.count)>=rank);
  return !found||found.le==="+Inf"?"> "+formatMs(buckets.at(-2)?.le??10,scale)+" ms":"≤ "+formatMs(found.le,scale)+" ms";
 }
 function validateHistogram(hist,label){
  if(!Array.isArray(hist)||hist.length<2||hist.length>64)throw new Error(label);
  let lastCount=0n,prevLe=0;
  for(let i=0;i<hist.length;i++){
   const b=hist[i];
   if(!object(b)||!integer(b.count)||BigInt(b.count)<lastCount)throw new Error(label);
   if(i===hist.length-1){
    if(b.le!=="+Inf")throw new Error(label);
   }else{
    if(typeof b.le!=="string"||!/^(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?$/.test(b.le))throw new Error(label);
    const num=Number(b.le);
    if(!Number.isFinite(num)||num<=prevLe)throw new Error(label);
    prevLe=num;
   }
   lastCount=BigInt(b.count);
  }
  return lastCount;
 }
 const sources=raw.sources.map(s=>{
  if(!object(s)||typeof s.source!=="string"||!/^[A-Za-z0-9_-]{1,64}$/.test(s.source)||seen.has(s.source)||
    typeof s.role!=="string"||!/^[a-z][a-z0-9-]{0,31}$/.test(s.role)||!timestamp(s.observedAt)||
    Date.parse(s.observedAt)<Date.parse(raw.startedAt)||Date.parse(s.observedAt)>Date.parse(payload.asOf)||
    !["UP","DOWN","UNAVAILABLE"].includes(s.health)||!Array.isArray(s.receipts)||s.receipts.length>cfg.limits.maxTelemetryReceipts)throw new Error("Invalid source");
  seen.add(s.source);
  if(s.pool!==null&&(!object(s.pool)||!["active","idle","pending","capacity"].every(k=>integer(s.pool[k]))||s.pool.capacity==="0"))throw new Error("Invalid pool");
  if(s.health==="UNAVAILABLE"&&(s.pool!==null||s.processHistogram!==null||s.receipts.length||s.receiptWindowSeconds!==null))throw new Error("Unavailable source with data");
  const percentiles=[50,95,99,99.9];
  let process=null;
  if(s.processHistogram!==null){
   const last=validateHistogram(s.processHistogram,"Invalid histogram");
   process={count:String(last),latency:percentiles.map(p=>percentile(s.processHistogram,last,Math.round(p*10)))};
  }
  let lanes=null,authorityWait=null;
  if(s.clearingLanes!=null){
   const l=s.clearingLanes;
   if(s.role!=="clearing"||s.health==="UNAVAILABLE"||!object(l)||!["configured","active","busyMs","capacityMs"].every(k=>integer(l[k]))||
      BigInt(l.configured)<1n||BigInt(l.configured)>BigInt(cfg.limits.maxClearingLanes)||BigInt(l.active)>BigInt(l.configured)||BigInt(l.busyMs)>BigInt(l.capacityMs))throw new Error("Invalid lane measurements");
   const capacity=BigInt(l.capacityMs),ratio=capacity===0n?null:BigInt(l.busyMs)*10000n/capacity;
   lanes={active:l.active,configured:l.configured,occupancy:ratio===null?"Unavailable":String(ratio/100n)+"."+String(ratio%100n).padStart(2,"0")+"%"};
  }
  if(s.authorityExecutorWait!=null){
   if(s.role!=="authority"||s.health==="UNAVAILABLE")throw new Error("Invalid authority wait histogram");
   const last=validateHistogram(s.authorityExecutorWait,"Invalid authority wait histogram");
   authorityWait={count:String(last),latency:percentiles.map(p=>percentile(s.authorityExecutorWait,last,Math.round(p*10)))};
  }
  const window=s.receiptWindowSeconds;
  if(window!==null&&(!integer(window)||Number(window)<cfg.limits.minReceiptWindowSeconds||Number(window)>cfg.limits.maxReceiptWindowSeconds))throw new Error("Invalid receipt window");
  const ops=new Set();
  const receipts=s.receipts.map(r=>{
   if(!object(r)||typeof r.operation!=="string"||!/^(?:pacs|camt|pain)\.[0-9]{3}$/.test(r.operation)||ops.has(r.operation)||window===null||
      !integer(r.completed)||!integer(r.failed)||
      typeof r.latency_seconds_sum!=="string"||!/^[0-9]+(?:\.[0-9]+)?$/.test(r.latency_seconds_sum)||r.latency_seconds_sum.length>64)throw new Error("Invalid receipt metrics");
   const bucketEntries=[],seenSec=new Set();
   for(const k of Object.keys(r)){
    if(k==="operation"||k==="completed"||k==="failed"||k==="latency_seconds_sum")continue;
    const m=/^le_([0-9]+(?:\.[0-9]+)?)(ms|s)$/.exec(k);
    if(!m||!integer(r[k]))throw new Error("Invalid receipt metrics");
    const sec=m[2]==="ms"?Number(m[1])/1000:Number(m[1]);
    if(!Number.isFinite(sec)||sec<=0||seenSec.has(sec))throw new Error("Invalid receipt buckets");
    seenSec.add(sec);bucketEntries.push({sec,k});
   }
   if(bucketEntries.length<1||bucketEntries.length>32)throw new Error("Invalid receipt buckets");
   bucketEntries.sort((a,b)=>a.sec-b.sec);
   ops.add(r.operation);const total=BigInt(r.completed);let last=0n;
   if(BigInt(r.failed)>total)throw new Error("Invalid failure count");
   const buckets=bucketEntries.map(({sec,k})=>{
    const n=BigInt(r[k]);if(n<last||n>total)throw new Error("Invalid receipt buckets");last=n;return {le:String(sec),count:r[k]};
   });buckets.push({le:"+Inf",count:r.completed});
   const rate=BigInt(r.completed)*100n/BigInt(window);
   return {operation:r.operation,completed:r.completed,failed:r.failed,rate:String(rate/100n)+"."+String(rate%100n).padStart(2,"0"),
    latency:percentiles.map(p=>percentile(buckets,total,Math.round(p*10)))};
  });
  return {source:s.source,role:s.role,observedAt:s.observedAt,health:s.health,pool:s.pool,process,lanes,authorityWait,window,receipts};
 });
 return {asOf:payload.asOf,sources};
}

export function parseDurableTelemetry(payload,scope,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(payload,scope);
 if(!object(payload)||payload.schema!=="ipn-portal-observation-v1"||payload.section!=="durable-telemetry"||
    typeof payload.dataBase64!=="string"||payload.dataBase64.length>cfg.limits.maxDurableEnvelopeBytes||!Number.isFinite(Date.parse(payload.asOf)))throw new Error("Invalid durable telemetry envelope");
 const r=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(payload.dataBase64),c=>c.charCodeAt(0))));
 const integer=v=>typeof v==="string"&&/^(0|[1-9][0-9]{0,18})$/.test(v)&&BigInt(v)<=9223372036854775807n;
 if(!object(r)||r.schema!=="ipn-durable-telemetry-v1"||![r.intervalMs,r.postingsBefore,r.postingsAfter,r.rowCap,r.lockBackends].every(integer)||
    !Number.isFinite(Date.parse(r.from))||!Number.isFinite(Date.parse(r.until))||Date.parse(r.until)>Date.parse(payload.asOf)||
    Math.abs(Date.parse(r.until)-Date.parse(r.from)-Number(r.intervalMs))>1||
    BigInt(r.intervalMs)<BigInt(cfg.limits.minDurableIntervalMs)||BigInt(r.intervalMs)>BigInt(cfg.limits.maxDurableIntervalMs)||
    BigInt(r.rowCap)<1n||BigInt(r.rowCap)>BigInt(cfg.limits.maxDurableRowCap)||
    BigInt(r.postingsAfter)<BigInt(r.postingsBefore))throw new Error("Invalid durable observation");
 function queue(q){
  if(!object(q)||!integer(q.count)||BigInt(q.count)>BigInt(r.rowCap)+1n||q.truncated!==(BigInt(q.count)>BigInt(r.rowCap))||
     (q.count==="0"?q.sampleAgeMs!==null:!integer(q.sampleAgeMs)))throw new Error("Invalid queue observation");
  return {count:(q.truncated?"≥ ":"")+q.count,age:q.sampleAgeMs===null?"Unavailable":(q.truncated?"≥ ":"")+q.sampleAgeMs+" ms"};
 }
 if(r.lockBackends==="0"?r.lockSampleAgeMs!==null:!integer(r.lockSampleAgeMs))throw new Error("Invalid lock observation");
 const delta=BigInt(r.postingsAfter)-BigInt(r.postingsBefore),rate=delta*100000n/BigInt(r.intervalMs);
 return {from:r.from,until:r.until,asOf:payload.asOf,delta:String(delta),rate:String(rate/100n)+"."+String(rate%100n).padStart(2,"0"),
  authority:queue(r.authority),dispatch:queue(r.dispatch),outstanding:queue(r.outstanding),locks:r.lockBackends,lockAge:r.lockSampleAgeMs===null?"Unavailable":r.lockSampleAgeMs+" ms"};
}

function parseLocalDispatch(p,id,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 const d=p.data,instant=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(d)||reference(d.attemptId)!==id||typeof d.receiver!=="string"||!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(d.receiver)||
    typeof d.amount!=="string"||!/^\d{1,16}\.\d{4}$/.test(d.amount)||BigInt(d.amount.replace(".",""))<=0n||
    d.currency!==cfg.settlementCurrency||!instant(d.dispatchedAt)||!["LOCAL_PENDING","LOCAL_CREDIT_ATTESTED","LOCAL_COMPLETED","LOCAL_NONCREDIT_ATTESTED"].includes(d.state)||
    !["INQUIRY_ONLY","POST_ONCE_IF_VERIFIED"].includes(d.action)||
    (d.action==="POST_ONCE_IF_VERIFIED"?(d.state!=="LOCAL_PENDING"||!instant(d.postUntil)||Date.parse(d.postUntil)<Date.parse(d.dispatchedAt)):d.postUntil!==null))
    throw new Error("Invalid local dispatch summary");
 const meaning={LOCAL_PENDING:"Local dispatch recorded; beneficiary credit not established",LOCAL_CREDIT_ATTESTED:"Customer credit attested; release completion not established",LOCAL_COMPLETED:"Local completion recorded",LOCAL_NONCREDIT_ATTESTED:"Not credited; funds remain held, no retry"}[d.state];
 return {asOf:p.asOf,outcome:"found",attempt:id,fields:[
  ["Claim reference",reference(d.claimId)],["Attempt reference",id],["Receiving institution",d.receiver],
  ["Amount",display(d.amount,"money",d.currency)],["Recorded state",d.state],["Meaning",meaning],["Dispatched at",d.dispatchedAt],
  ["Recorded posting window",d.postUntil??"No active posting window"],["Institution action",d.action],
  ["Control","Historical observation only. Verify independently using the institution's posting system; do not post or retry from this screen."]
 ]};
}
function parseClaimResult(p,scope,id,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(p,scope);
 const instant=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(p)||p.schema!=="ipn-portal-inquiry-v1"||p.kind!=="claimResult"||p.reference!==reference(id)||
    p.outcome!=="found"||!instant(p.asOf)||!object(p.data)||has(p,"nativeBodyBase64"))throw new Error("Invalid claim result envelope");
 const d=p.data;
 const keys=(o,names)=>object(o)&&Object.keys(o).length===names.length&&names.every(k=>has(o,k));
 if(!object(d)||reference(d.requestId)!==id)throw new Error("Claim result correlation mismatch");
 const fields=[["Original request",id]];
 const response={asOf:p.asOf,outcome:"found",fields};
 if(d.processing==="QUEUED"){
  if(!keys(d,["processing","requestId"]))throw new Error("Invalid queued claim result");
  fields.push(["Processing","QUEUED"],["Meaning","Awaiting independent evidence verification; no payment established"]);
  return response;
 }
 if(!keys(d,["processing","requestId","operation","outcome","error","result"])||d.processing!=="COMPLETE"||!["ipn.claim.lookup","ipn.claim.redeem","ipn.claim.credit.submit"].includes(d.operation)||!["COMPLETED","REJECTED"].includes(d.outcome))throw new Error("Invalid claim result");
 fields.push(["Operation",d.operation],["Outcome",d.outcome]);
 if(d.outcome==="REJECTED"){
  if(d.result!==null||!["evidence_rejected","evidence_expired","malformed","conflict","claim_busy","unavailable","not_permitted","rejected","signature_invalid","operation_mismatch"].includes(d.error))throw new Error("Invalid rejection");
  fields.push(["Reason",d.error],["Meaning","Request rejected; no beneficiary credit established by this result"]);
  return response;
 }
 if(d.error!==null||!object(d.result))throw new Error("Invalid completed result");
 const v=d.result;
 if(d.operation==="ipn.claim.lookup"){
  fields.push(["Discovery reference",reference(v.lookupId)]);
  if(!keys(v,["lookupId","claims","nextAfter"])||!Array.isArray(v.claims)||v.claims.length>cfg.limits.maxClaimLookupItems)throw new Error("Invalid discovery page");
  const seen=new Set();
  response.claims=v.claims.map(item=>{
   if(!keys(item,["claimId","platform","amount","currency","purpose","expiresAt"])||typeof item.platform!=="string"||!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(item.platform)||
      typeof item.amount!=="string"||!/^\d{1,16}\.\d{4}$/.test(item.amount)||BigInt(item.amount.replace(".",""))<=0n||
      item.currency!==cfg.settlementCurrency||!cfg.taxonomies.payoutPurposes.includes(item.purpose)||!instant(item.expiresAt))throw new Error("Invalid discovered claim");
   const claim=reference(item.claimId);if(seen.has(claim))throw new Error("Duplicate discovered claim");seen.add(claim);
   return [claim,item.platform,display(item.amount,"money",item.currency),item.purpose,item.expiresAt];
  });
  if(v.nextAfter!==null&&(reference(v.nextAfter)!==response.claims.at(-1)?.[0]))throw new Error("Invalid discovery cursor");
  fields.push(["Claims on this page",String(response.claims.length)],["Next discovery cursor",v.nextAfter??"None"],["Meaning","Historical verified discovery result; current availability and redemption require fresh evidence"]);
 }else{
  const claim=reference(v.claimId),attempt=reference(v.attemptId);
  fields.push(["Claim reference",claim],["Attempt reference",attempt]);
  response.attempt=attempt;
  if(d.operation==="ipn.claim.redeem"){
   if(!keys(v,["claimId","attemptId","state","usableUntil"])||v.state!=="AUTHORIZED_NOT_PAID"||!instant(v.usableUntil))throw new Error("Invalid redemption authorization");
   fields.push(["State",v.state],["Usable until",v.usableUntil],["Meaning","Authorized destination; not paid"]);
  }else if(keys(v,["claimId","attemptId","closure","state"])&&v.state==="LOCAL_NONCREDIT_ATTESTED"){
   fields.push(["State",v.state],["Closure reference",reference(v.closure)],["Meaning","Non-credit closure recorded; funds remain held, no retry"]);
  }else{
   if(!keys(v,["claimId","attemptId","evidence","state"])||!["BENEFICIARY_CREDIT_ATTESTED","LOCAL_CREDIT_ATTESTED"].includes(v.state))throw new Error("Invalid credit receipt");
   fields.push(["State",v.state],["Evidence reference",reference(v.evidence)],["Meaning","Credit evidence recorded; check current attempt status"]);
  }
 }
 return response;
}

const CLAIM_STATES=Object.freeze({
 AUTHORIZED:"Identity and ownership authorization recorded; not paid",
 AUTHORIZATION_EXPIRED:"Authorization expired; do not infer a release or retry",
 PROCESSING:"Processing; beneficiary credit not yet attested",
 RETURNED:"Interbank payment returned to sponsor; not beneficiary credit",
 PAID:"Receiving institution's verified customer-credit attestation recorded",
 NOT_CREDITED:"Not credited — under review; funds remain reserved, no retry",
 EXPIRED:"Expired — no beneficiary credit established"
});
function parseClaimStatus(p,scope,id,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(p,scope);
 if(!object(p)||p.schema!=="ipn-portal-native-inquiry-v1"||p.kind!=="claimStatus"||
    p.reference!==reference(id)||p.nativeStatus!==200||typeof p.asOf!=="string"||!Number.isFinite(Date.parse(p.asOf))||
    typeof p.nativeBodyBase64!=="string"||p.nativeBodyBase64.length>cfg.limits.maxClaimStatusBytes)throw new Error("Invalid claim status envelope");
 const d=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(p.nativeBodyBase64),c=>c.charCodeAt(0))));
 const instant=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 if(!object(d)||reference(d.attemptId)!==id||typeof d.receiver!=="string"||!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(d.receiver)||
    typeof d.amount!=="string"||!/^[0-9]{1,16}\.[0-9]{4}$/.test(d.amount)||BigInt(d.amount.replace(".",""))<=0n||
    d.currency!==cfg.settlementCurrency||!["LOCAL","INTERBANK"].includes(d.route)||!has(CLAIM_STATES,d.state)||
    !instant(d.usableUntil)||(d.state==="PAID"?!instant(d.paidAt):d.paidAt!==null)||
    (d.state==="NOT_CREDITED"&&d.route!=="LOCAL")||(d.state==="RETURNED"&&d.route!=="INTERBANK"))
    throw new Error("Invalid claim status body");
 return {asOf:p.asOf,outcome:"found",fields:[
 ["Claim reference",reference(d.claimId)],["Attempt reference",d.attemptId],["Receiving institution",d.receiver],
 ["Claim amount",display(d.amount,"money",d.currency)],["Route",d.route],["Recorded state",d.state],
 ["Meaning",CLAIM_STATES[d.state]],["Authorization usable until",d.usableUntil],["Attested credit time",d.paidAt??"Unavailable"]
 ]};
}

const PLATFORM_STATES=Object.freeze({
 PENDING_FUNDING:"Awaiting funding",AWAITING_FX_EXECUTION:"Awaiting attested FX execution",FUNDING_AUTHORIZED:"Funding authorized; not reserved",
 RESERVED:"Reserved; not beneficiary credit",INTENT_EXPIRED:"Intent expired",EXPIRY_PENDING_RELEASE:"Expiry pending release",EXPIRED:"Expired hold released",
 INTERBANK_PENDING:"Interbank pending",PENDING_INQUIRY:"Inquiry required; do not retry",INTERBANK_SETTLED:"Interbank settlement; beneficiary credit not yet attested",
 REJECTED:"Interbank rejection; not beneficiary credit",BENEFICIARY_CREDIT_ATTESTED:"Beneficiary credit attested",
 LOCAL_PENDING:"Local processing; do not retry",LOCAL_CREDIT_ATTESTED:"Local credit attested; hold completion pending",
 LOCAL_COMPLETED:"Local completion recorded",LOCAL_NONCREDIT_ATTESTED:"Not credited; funds remain held, no retry"
});
export function parsePlatformStatus(p,scope,id,kind,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 requireScope(p,scope);reference(id);
 const instant=v=>typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v));
 const decimal=v=>typeof v==="string"&&/^[0-9]{1,20}(?:\.[0-9]{1,8})?$/.test(v);
 if(!object(p)||p.schema!=="ipn-platform-status-v1"||p.kind!==kind||p.reference!==id||!instant(p.asOf)||
    !["payout","batch","fx","webhook"].includes(kind)||!["found","absent"].includes(p.outcome)||
    typeof p.bodyBase64!=="string"||p.bodyBase64.length>cfg.limits.maxEnvelopeBase64Bytes)throw new Error("Invalid platform status envelope");
 if(p.outcome==="absent"){
  if(p.bodyBase64!=="")throw new Error("Unexpected absent data");
  return {asOf:p.asOf,absent:true,fields:[],rows:[]};
 }
 const data=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(p.bodyBase64),c=>c.charCodeAt(0))));
 if(!object(data))throw new Error("Invalid platform data");
 function payout(d){
  if(!object(d)||!decimal(d.amount)||!/[1-9]/.test(d.amount)||d.currency!==cfg.settlementCurrency||!instant(d.expiresAt)||!has(PLATFORM_STATES,d.status))throw new Error("Invalid payout");
  return {claim:reference(d.claimId),amount:d.currency+" "+d.amount,state:d.status,meaning:PLATFORM_STATES[d.status],expires:d.expiresAt};
 }
 let fields=[],rows=[];
 if(kind==="payout"){
  const d=payout(data);fields=[["Platform reference",id],["Claim",d.claim],["Amount",d.amount],["Status",d.state],["Meaning",d.meaning],["Expiry",d.expires]];
 }else if(kind==="batch"){
  if(reference(data.batchId)!==id||!Array.isArray(data.items)||data.items.length<1||data.items.length>cfg.limits.maxBatchItems)throw new Error("Invalid batch");
  const refs=new Set(),claims=new Set();
  rows=data.items.map((item,i)=>{
   if(!object(item)||item.ordinal!==i+1)throw new Error("Invalid batch item");
   const ref=reference(item.reference),d=payout(item.payout);
   if(refs.has(ref)||claims.has(d.claim))throw new Error("Duplicate batch item");refs.add(ref);claims.add(d.claim);
   return [String(item.ordinal),ref,d.claim,d.amount,d.state,d.meaning,d.expires];
  });
  fields=[["Batch",id],["Items",String(rows.length)]];
 }else if(kind==="fx"){
  const states=["PENDING_QUOTE","REQUEST_EXPIRED","QUOTED","QUOTE_UNAVAILABLE","BOUND"];
  if(reference(data.quoteId)!==id||!states.includes(data.status)||typeof data.sourceCurrency!=="string"||!/^[A-Z]{3}$/.test(data.sourceCurrency)||
     data.targetCurrency!==cfg.settlementCurrency||!decimal(data.sourceAmount)||!/[1-9]/.test(data.sourceAmount))throw new Error("Invalid FX status");
  const quoted=["QUOTED","QUOTE_UNAVAILABLE","BOUND"].includes(data.status);
  const gross=has(data,"grossAmount")?data.grossAmount:data.grossGhs;
  const markup=has(data,"markupAmount")?data.markupAmount:data.markupGhs;
  const net=has(data,"netAmount")?data.netAmount:data.netGhs;
  const terms=[data.rate,gross,markup,net];
  if(quoted?(!terms.every(decimal)||!Number.isSafeInteger(data.markupBps)||data.markupBps<0||data.markupBps>10000||!instant(data.expiresAt)):
     (terms.some(v=>v!==null)||data.markupBps!==null||data.expiresAt!==null))throw new Error("Invalid FX terms");
  const ccy=data.targetCurrency;
  fields=[["Quote",id],["Claim",reference(data.claimId)],["Platform reference",reference(data.reference)],["Status",data.status],
   ["Source amount",data.sourceCurrency+" "+data.sourceAmount],["Rate ("+ccy+" per source unit)",data.rate??"Unavailable"],
   ["Gross "+ccy,gross??"Unavailable"],["Markup (basis points)",String(data.markupBps??"Unavailable")],
   ["Markup "+ccy,markup??"Unavailable"],["Net "+ccy,net??"Unavailable"],["Expiry",data.expiresAt??"Unavailable"]];
 }else{
  const states=["QUEUED","LEASED","RETRY_SCHEDULED","PENDING_RETRY","ACKNOWLEDGED"];
  if(reference(data.eventId)!==id||!states.includes(data.status)||typeof data.kind!=="string"||!/^[A-Z_]{1,64}$/.test(data.kind)||
     !instant(data.occurredAt)||typeof data.attempts!=="string"||!/^(0|[1-9][0-9]{0,18})$/.test(data.attempts)||
     (data.status==="ACKNOWLEDGED"?!instant(data.acknowledgedAt):data.acknowledgedAt!==null)||
     (data.status==="QUEUED")!==(data.attempts==="0"))throw new Error("Invalid webhook status");
  fields=[["Event",id],["Claim",reference(data.claimId)],["Platform reference",reference(data.reference)],["Event type",data.kind],
   ["Occurred",data.occurredAt],["Delivery state",data.status],["Attempts",data.attempts],["Acknowledged",data.acknowledgedAt??"Unavailable"]];
 }
 return {asOf:p.asOf,absent:false,fields,rows};
}

/** The platform must retain the original non-identity business references before submission. */
export function fxRequest(quote,claim,platformReference,currency,amount,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 for(const id of [quote,claim,platformReference])reference(id);
 if(typeof currency!=="string"||!/^[A-Z]{3}$/.test(currency)||currency===cfg.settlementCurrency||
    typeof amount!=="string"||!/^\d{1,16}(?:\.\d{1,4})?$/.test(amount)||!/[1-9]/.test(amount))throw new Error("Invalid FX request");
 return [quote,claim,platformReference,currency,amount].join("|");
}
export function parseFxRequestReceipt(payload,scope,command,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 const [quote,claim,platformReference,currency,amount]=command.split("|");
 fxRequest(quote,claim,platformReference,currency,amount,cfg);
 const result=parsePlatformStatus(payload,scope,quote,"fx",cfg);
 const fields=new Map(result.fields);
 const canonical=v=>{const [whole,fraction=""]=v.split(".");return BigInt(whole)*10000n+BigInt(fraction.padEnd(4,"0"));};
 const source=fields.get("Source amount")?.split(" ");
 if(result.absent||fields.get("Claim")!==claim||fields.get("Platform reference")!==platformReference||!source||
    source.length!==2||source[0]!==currency||!/^\d{1,20}(?:\.\d{1,4})?$/.test(source[1])||
    canonical(source[1])!==canonical(amount))throw new Error("FX receipt correlation mismatch");
 return result;
}

/** @internal Monitoring-receipt correlation helper only; raw identity payout intake is blocked in the browser. */
export function parsePayoutReceipt(payload,scope,claim,ref,amount,expiry,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 reference(claim);reference(ref);
 const result=parsePlatformStatus(payload,scope,ref,"payout",cfg),fields=new Map(result.fields);
 const exact=v=>{if(!/^\d{1,16}(?:\.\d{1,4})?$/.test(v))throw new Error("Invalid receipt amount");const [w,f=""]=v.split(".");return BigInt(w)*10000n+BigInt(f.padEnd(4,"0"));};
 const prefix=cfg.settlementCurrency+" ";
 if(result.absent||fields.get("Claim")!==claim||fields.get("Expiry")!==expiry||
    !fields.get("Amount")?.startsWith(prefix)||exact(fields.get("Amount").slice(prefix.length))!==exact(amount))throw new Error("Payout receipt correlation mismatch");
 return result;
}

/** @internal Monitoring-receipt correlation helper only; raw identity batch intake is blocked in the browser. */
export function parseBatchSubmitReceipt(payload,scope,batch,expected,config=DEFAULT_CONFIG){
 const cfg=resolveConfig(config);
 reference(batch);
 const result=parsePlatformStatus(payload,scope,batch,"batch",cfg);
 if(result.absent||result.rows.length!==expected.length)throw new Error("Batch receipt count mismatch");
 const exact=v=>{if(!/^\d{1,16}(?:\.\d{1,4})?$/.test(v))throw new Error("Invalid amount");const [w,f=""]=v.split(".");return BigInt(w)*10000n+BigInt(f.padEnd(4,"0"));};
 const prefix=cfg.settlementCurrency+" ";
 for(let i=0;i<expected.length;i++){
  const [ordinal,ref,claim,amount,,,expiry]=result.rows[i],e=expected[i];
  if(ordinal!==String(i+1)||ref!==e.ref||claim!==e.claim||expiry!==e.expiry||!amount.startsWith(prefix)||exact(amount.slice(prefix.length))!==exact(e.amount))throw new Error("Batch receipt correlation mismatch");
 }
 return result;
}

export function claimSubmissionCommand(action,id){
 if(!["lookup","redeem","credit"].includes(action))throw new Error("Invalid claim action");
 return action+"|"+reference(id);
}
export function parseClaimSubmissionReceipt(payload,scope,action,id){
 requireScope(payload,scope);claimSubmissionCommand(action,id);
 if(!object(payload)||payload.schema!=="ipn-portal-claim-submission-v1"||payload.action!==action||payload.requestId!==id||
    !["QUEUED","UNKNOWN"].includes(payload.state))throw new Error("Invalid claim submission receipt");
 return payload.state;
}
