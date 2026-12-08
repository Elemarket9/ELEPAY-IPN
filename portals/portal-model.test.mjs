import test from "node:test";
import assert from "node:assert/strict";
import {sameOriginPath,parseSession,parseSection,cursor,display,filterRows,statesFor,reference,parseInquiry,ScopeError} from "./portal-model.mjs";
const base="https://portal.example.test/workspace/";
function fixture(){return {schema:"ipn-portal-session-v1",identity:{displayName:"Test only",scope:"TEST-A"},environment:"test",views:["participant"],endpoints:{participant:{liquidity:"/read/liquidity",events:"/read/events"}}};}
test("endpoints must remain same-origin and canonical",()=>{
 assert.equal(sameOriginPath("/read/liquidity",base).href,"https://portal.example.test/read/liquidity");
 for(const p of ["https://evil.test","//evil.test/x","/\\evil.test","/../read","/read?x=1","/%2e%2e/read","/x#fragment"])assert.throws(()=>sameOriginPath(p,base));
});
test("session only accepts granted view and section routes",()=>{
 assert.equal(parseSession(fixture(),base).identity.scope,"TEST-A");
 const f=fixture();f.endpoints.operator={network:"/network"};assert.throws(()=>parseSession(f,base));
 const g=fixture();g.endpoints.participant.network="/network";assert.throws(()=>parseSession(g,base));
 const h=fixture();h.views=["constructor"];assert.throws(()=>parseSession(h,base));
});
test("reject foreign scope, malformed payload and non-advancing pages",()=>{
 const p={schema:"ipn-portal-data-v1",scope:"TEST-A",asOf:"2026-01-01T00:00:00Z",data:{events:[{sequence:"1"}],nextCursor:"1"}};
 assert.equal(parseSection("events",p,"TEST-A").next,"1");
 assert.throws(()=>parseSection("events",p,"TEST-B"));
 assert.throws(()=>parseSection("events",p,"TEST-A","1"));
 assert.throws(()=>parseSection("events",{...p,data:{events:[null]}},"TEST-A"));
});
test("large cursors and financial amounts stay exact",()=>{
 assert.equal(cursor("9223372036854775807"),"9223372036854775807");
 assert.throws(()=>cursor(9007199254740992));assert.throws(()=>cursor("9223372036854775808"));
 assert.equal(display("9999999999999999.0001","money","GHS"),"GHS 9,999,999,999,999,999.0001");
 assert.equal(display(0,"money","GHS"),"Unavailable");
 assert.equal(display(null,"money","GHS"),"Unavailable");
 assert.equal(display("0.0000","money","GHS"),"GHS 0.0000");
});
test("workflow destinations must be granted, known and same-origin",()=>{
 const f=fixture();f.workflows={participant:{review:"/bank/review"}};
 assert.equal(parseSession(f,base).workflows.participant.review,"/bank/review");
 f.workflows.participant.review="//elsewhere.test";assert.throws(()=>parseSession(f,base));
 f.workflows={operator:{governance:"/admin"}};assert.throws(()=>parseSession(f,base));
});
test("filter uses visible fields and states only, without mutating records",()=>{
 const rows=[{transferId:"ABC",reviewState:"PENDING",secret:"hidden"},{transferId:"DEF",reviewState:"DENY"}];
 assert.deepEqual(statesFor("risk",rows),["DENY","PENDING"]);
 assert.deepEqual(filterRows("risk",rows,"abc","PENDING"),[rows[0]]);
 assert.deepEqual(filterRows("risk",rows,"hidden",""),[]);
 assert.equal(rows.length,2);
});

test("inquiry routes are participant scoped and same-origin",()=>{
 const f=fixture();f.inquiries={request:"/authorized/receipt"};assert.equal(parseSession(f,base).inquiries.request,"/authorized/receipt");
 f.inquiries={request:"//external.test/receipt"};assert.throws(()=>parseSession(f,base));
 f.inquiries={money:"/authorized/receipt"};assert.throws(()=>parseSession(f,base));
 f.views=[];f.endpoints={};f.inquiries={request:"/authorized/receipt"};assert.throws(()=>parseSession(f,base));
});
test("inquiries reject cross-scope, cross-operation and wrong reference",()=>{
 const id="12345678-1234-1234-1234-123456789abc";
 const p={schema:"ipn-portal-inquiry-v1",scope:"TEST-A",kind:"request",reference:id,asOf:"2026-01-01T00:00:00Z",outcome:"found",data:{processing:"QUEUED",privateField:"not rendered"}};
 assert.equal(reference(id),id);assert.throws(()=>reference(id.toUpperCase()));
 assert.equal(parseInquiry("request",p,"TEST-A",id).fields[0][1],"QUEUED");
 assert.throws(()=>parseInquiry("request",p,"TEST-B",id));
 assert.throws(()=>parseInquiry("finality",p,"TEST-A",id));
 assert.throws(()=>parseInquiry("request",p,"TEST-A","12345678-1234-1234-1234-123456789abd"));
 assert.deepEqual(parseInquiry("request",{...p,outcome:"absent"},"TEST-A",id).fields,[]);
 assert.throws(()=>parseInquiry("request",{...p,outcome:"rejected"},"TEST-A",id));
 assert.equal(parseInquiry("request",p,"TEST-A",id).fields.some(([,value])=>value==="not rendered"),false);
});

test("a mismatched authorization scope has a distinct fatal error",()=>{
 const p={schema:"ipn-portal-data-v1",scope:"other",asOf:"2026-01-01T00:00:00Z",data:{}};
 assert.throws(()=>parseSection("liquidity",p,"TEST-A"),ScopeError);
 assert.throws(()=>parseInquiry("request",{scope:"other"},"TEST-A","12345678-1234-1234-1234-123456789abc"),ScopeError);
});

test("record details only show approved fields and transfer evidence references",async()=>{const {recordDetails,evidenceReference}=await import("./portal-model.mjs");const transferId="12345678-1234-1234-1234-123456789abc";const item={transferId,amount:"3.0001",currency:"GHS",secret:"never display"};const fields=recordDetails("events",item);assert.ok(fields.some(([name,value])=>name==="Amount"&&value==="GHS 3.0001"));assert.ok(!JSON.stringify(fields).includes("never display"));assert.equal(evidenceReference("events",item),transferId);assert.equal(evidenceReference("participants",item),null);assert.equal(evidenceReference("risk",{transferId:"invalid"}),null);assert.throws(()=>recordDetails("network",item));});

test("native read envelopes are correlated and preserve safe numeric cursors",()=>{
 const p={schema:"ipn-portal-native-read-v1",scope:"TEST-A",section:"events",cursor:"0",asOf:"2026-01-01T00:00:00Z",nativeBodyBase64:btoa('{"events":[{"sequence":42,"amount":"2.0000","currency":"GHS"}],"nextCursor":42}')};
 const result=parseSection("events",p,"TEST-A");assert.equal(result.next,"42");assert.equal(result.items[0].sequence,"42");
 assert.throws(()=>parseSection("risk",p,"TEST-A"));assert.throws(()=>parseSection("events",p,"TEST-A","1"));
 assert.throws(()=>parseSection("events",{...p,nativeBodyBase64:"!invalid!"},"TEST-A"));
 assert.throws(()=>parseSection("events",p,"OTHER"));
});
test("native unsafe cursor is exact or rejected on older engines, never rounded",()=>{
 const p={schema:"ipn-portal-native-read-v1",scope:"TEST-A",section:"events",cursor:"0",asOf:"2026-01-01T00:00:00Z",nativeBodyBase64:btoa('{"events":[{"sequence":9007199254740993}],"nextCursor":9007199254740993}')};
 let supported=false;JSON.parse("1",(_k,v,ctx)=>{supported=ctx?.source==="1";return v;});
 if(supported){const r=parseSection("events",p,"TEST-A");assert.equal(r.next,"9007199254740993");assert.equal(r.items[0].sequence,"9007199254740993");}
 else assert.throws(()=>parseSection("events",p,"TEST-A"));
});

test("native inquiry receipts stay correlated and queued is not finality",()=>{
 const id="12345678-1234-1234-1234-123456789abc";
 const p={schema:"ipn-portal-native-inquiry-v1",scope:"TEST-A",kind:"request",reference:id,asOf:"2026-01-01T00:00:00Z",nativeStatus:202,nativeBodyBase64:btoa('{"processing":"QUEUED"}')};
 assert.equal(parseInquiry("request",p,"TEST-A",id).fields[0][1],"QUEUED");
 assert.throws(()=>parseInquiry("request",{...p,nativeStatus:200},"TEST-A",id));
 assert.throws(()=>parseInquiry("request",{...p,nativeBodyBase64:btoa('{"processing":"COMPLETE"}')},"TEST-A",id));
 assert.throws(()=>parseInquiry("finality",{...p,kind:"finality"},"TEST-A",id));
 assert.throws(()=>parseInquiry("request",p,"TEST-B",id));
 assert.throws(()=>parseInquiry("review",p,"TEST-A",id));
});

test("review route and response require exact authorized scope and correlation",async()=>{
 const {parseReviewResult}=await import("./portal-model.mjs");const session=fixture();session.actions={review:"/action/review"};
 assert.equal(parseSession(session,base).actions.review,"/action/review");
 assert.throws(()=>parseSession({...session,actions:{review:"//foreign.test"}},base));
 const id="12345678-1234-1234-1234-123456789abc",grant="12345678-1234-1234-1234-123456789abd";
 const p={schema:"ipn-portal-review-v1",scope:"TEST-A",transferId:id,requestId:grant,state:"QUEUED"};
 assert.equal(parseReviewResult(p,"TEST-A",id,grant),"QUEUED");
 assert.throws(()=>parseReviewResult({...p,state:"SETTLED"},"TEST-A",id,grant));
 assert.throws(()=>parseReviewResult(p,"TEST-B",id,grant));
 assert.throws(()=>parseReviewResult(p,"TEST-A",id,id));
});

test("operator grants are scoped and responses cannot misrepresent reads as commits",async()=>{
 const {parseGovernanceResult}=await import("./portal-model.mjs");
 const p=fixture();p.views=["operator"];p.endpoints={operator:{}};p.actions={governance:"/action/governance"};p.governanceOperations=["pause","recovery-status"];
 assert.equal(parseSession(p,base).governanceOperations.length,2);
 assert.throws(()=>parseSession({...p,governanceOperations:["credit"]},base));
 assert.throws(()=>parseSession({...p,views:["participant"],endpoints:{participant:{}}},base));
 const id="12345678-1234-1234-1234-123456789abc";
 const r={schema:"ipn-portal-governance-v1",scope:"TEST-A",operation:"pause",requestId:id,state:"COMMITTED",outputBase64:btoa("42")};
 assert.equal(parseGovernanceResult(r,"TEST-A","pause",id).output,"42");
 assert.throws(()=>parseGovernanceResult({...r,state:"READ"},"TEST-A","pause",id));
 assert.throws(()=>parseGovernanceResult(r,"OTHER","pause",id));
});

test("structured reports preserve exact large monetary values and reject unexpected columns",async()=>{
 const {parseReport}=await import("./portal-model.mjs");
 const report={schema:"ipn-structured-report-v1",operation:"fee-statement",asOf:"2026-01-01T00:00:00Z",columns:["participant","day","payments","fees"],rows:[["BANK-A","2026-01-01","9007199254740993","9999999999999999.0001"]]};
 assert.equal(parseReport(JSON.stringify(report),"fee-statement").rows[0][3],"9999999999999999.0001");
 assert.throws(()=>parseReport(JSON.stringify({...report,columns:["participant","day","payments","secret"]}),"fee-statement"));
 assert.throws(()=>parseReport(JSON.stringify({...report,rows:[["BANK-A","2026-01-01",123,"1.0000"]]}),"fee-statement"));
});

test("regulatory publication is restricted to its signed date range and session",async()=>{
 const {REPORT_COLUMNS}=await import("./portal-model.mjs");
 const report={schema:"ipn-structured-report-v1",operation:"daily-statistics",asOf:"2026-01-02T00:00:00Z",columns:REPORT_COLUMNS["daily-statistics"],rows:[["2026-01-01","5","4","1","0","9007199254740993.0001","12.0","30.0","2"]]};
 const p={schema:"ipn-portal-publication-v1",scope:"TEST-A",asOf:"2026-01-02T00:00:01Z",from:"2026-01-01",to:"2026-01-01",reportBase64:btoa(JSON.stringify(report))};
 const out=parseSection("statistics",p,"TEST-A");assert.equal(out.items[0].settled_value,"9007199254740993.0001");assert.equal(out.period.from,p.from);
 assert.throws(()=>parseSection("statistics",{...p,from:"2026-01-02",to:"2026-01-02"},"TEST-A"));
 assert.throws(()=>parseSection("statistics",p,"OTHER"));assert.throws(()=>parseSection("liquidity",p,"TEST-A"));
});

test("witness observations distinguish no alarms from no settlement statements",()=>{
 const data={schema:"ipn-witness-observation-v1",alarmCount:"0",sequence:"0",head:"0".repeat(64),fundings:"0",fundingsDigest:"0".repeat(64),shards:"",statementsSeen:"0",statementsMatched:"0",latestMatchedStatement:null,alarms:[]};
 const p={schema:"ipn-portal-observation-v1",scope:"TEST-A",section:"reconciliation",asOf:"2026-01-01T00:00:00Z",dataBase64:btoa(JSON.stringify(data))};
 assert.equal(parseSection("reconciliation",p,"TEST-A").items[1].status,"No statements");
 assert.throws(()=>parseSection("reconciliation",p,"OTHER"));
 assert.throws(()=>parseSection("incidents",p,"TEST-A"));
});
test("incident observation is a bounded participant page including empty pages",()=>{
 const data={schema:"ipn-incident-observation-v1",participant:"BANK-A",after:"12",through:"12",pageFull:false,incidents:[]};
 const p={schema:"ipn-portal-observation-v1",scope:"TEST-A",section:"incidents",asOf:"2026-01-01T00:00:00Z",dataBase64:btoa(JSON.stringify(data))};
 const out=parseSection("incidents",p,"TEST-A");assert.equal(out.items.length,0);assert.match(out.observationNote,/BANK-A.*12/);
 assert.throws(()=>parseSection("incidents",{...p,dataBase64:btoa(JSON.stringify({...data,through:"13"}))},"TEST-A"));
});

test("registrar proof action is exclusive and its result is correlated to the exact uploaded digest",async()=>{
 const {parseOnboardingResult}=await import("./portal-model.mjs");
 const s=fixture();s.views=["registrar"];s.endpoints={};s.actions={onboarding:"/onboarding/verify"};
 assert.equal(parseSession(s,base).actions.onboarding,"/onboarding/verify");
 assert.throws(()=>parseSession({...s,views:["registrar","participant"]},base));
 assert.throws(()=>parseSession({...s,actions:{onboarding:"//external.test/verify"}},base));
 const id="12345678-1234-1234-1234-123456789abc",digest="a".repeat(64);
 const result={schema:"ipn-portal-onboarding-v1",scope:"TEST-A",challengeId:id,asOf:"2026-01-01T00:00:00Z",outcome:"PROOF_VERIFIED",participant:"BANK-A",keyId:"key-1",ticket:"ticket-1",digest,certificateFingerprint:"b".repeat(64),validFrom:"2025-12-31T00:00:00Z",validUntil:"2026-01-02T00:00:00Z",privateField:"never display"};
 assert.equal(parseOnboardingResult(result,"TEST-A",id,digest).length,8);
 assert.throws(()=>parseOnboardingResult(result,"OTHER",id,digest),ScopeError);
 assert.throws(()=>parseOnboardingResult(result,"TEST-A",id,"c".repeat(64)));
 assert.throws(()=>parseOnboardingResult({...result,outcome:"ACTIVATED"},"TEST-A",id,digest));
 assert.throws(()=>parseOnboardingResult({...result,validUntil:result.asOf},"TEST-A",id,digest));
 assert.ok(!JSON.stringify(parseOnboardingResult(result,"TEST-A",id,digest)).includes("never display"));
});

test("case intake validates corporate identifiers and exact receipt correlation",async()=>{
 const {caseSubmission,parseCaseResult}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc";
 const command=caseSubmission(id,"BANK-A","BANK","REG/1");
 const p={schema:"ipn-portal-case-v1",scope:"TEST-A",reference:id,participant:"BANK-A",category:"BANK",registration:"REG/1",recordedAt:"2026-01-01T00:00:00Z",state:"INTAKE_RECORDED"};
 assert.equal(parseCaseResult(p,"TEST-A",id,command).length,6);
 assert.throws(()=>parseCaseResult(p,"TEST-B",id,command),ScopeError);
 assert.throws(()=>parseCaseResult({...p,registration:"REG/2"},"TEST-A",id,command));
 assert.throws(()=>parseCaseResult({...p,state:"APPROVED"},"TEST-A",id));
 assert.throws(()=>caseSubmission(id,"BANK|X","BANK","REG/1"));
 assert.throws(()=>caseSubmission(id,"BANK-A","BANK","REG\n1"));
 const f=fixture();f.views=["registrar"];f.endpoints={};f.actions={onboardingCase:"/onboarding/case"};
 assert.equal(parseSession(f,base).actions.onboardingCase,"/onboarding/case");
 assert.throws(()=>parseSession({...f,views:["participant"]},base));
});

test("independent compliance result binds scope, case and distinct reviewers",async()=>{
 const {parseCompliance}=await import("./portal-model.mjs");
 const ref="12345678-1234-1234-1234-123456789abc";
 const maker={digest:"a".repeat(64),proofDigest:"b".repeat(64),evidence:"case/evidence",decision:"RECOMMEND",staff:"maker",recordedAt:"2026-01-01T00:00:00Z"};
 const checker={...maker,digest:"c".repeat(64),decision:"CONCUR",staff:"checker"};
 const p={schema:"ipn-portal-compliance-v1",scope:"TEST-A",reference:ref,caseDigest:"d".repeat(64),maker,checker};
 assert.equal(parseCompliance(p,"TEST-A",ref).checker.decision,"CONCUR");
 assert.throws(()=>parseCompliance(p,"TEST-B",ref),ScopeError);
 assert.throws(()=>parseCompliance({...p,checker:{...checker,staff:"MAKER"}},"TEST-A",ref));
 assert.throws(()=>parseCompliance({...p,checker:{...checker,proofDigest:"e".repeat(64)}},"TEST-A",ref));
 assert.throws(()=>parseCompliance({...p,checker:{...checker,decision:"ACTIVATED"}},"TEST-A",ref));
});

test("handoff accepts only scoped matching proof and current evidence",async()=>{
 const {parseHandoff}=await import("./portal-model.mjs");
 const ref="12345678-1234-1234-1234-123456789abc";
 const p={schema:"ipn-portal-handoff-v1",scope:"TEST-A",reference:ref,state:"REVIEW_MATCHED",proofDigest:"a".repeat(64),participant:"BANK-A",keyId:"key-1",challengeId:ref,asOf:"2026-01-01T00:00:00Z",challengeExpires:"2026-01-02T00:00:00Z",validUntil:"2026-01-03T00:00:00Z"};
 assert.equal(parseHandoff(p,"TEST-A",ref,true).digest,p.proofDigest);
 assert.throws(()=>parseHandoff(p,"TEST-B",ref,true),ScopeError);
 assert.throws(()=>parseHandoff(p,"TEST-A",ref,false));
 assert.throws(()=>parseHandoff({...p,state:"ATTESTED"},"TEST-A",ref,true));
 assert.throws(()=>parseHandoff({...p,challengeExpires:p.asOf},"TEST-A",ref,true));
});

test("tracking separates registry state and credential validity and rejects mismatched scopes",async()=>{
 const {parseTracking}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc",base={scope:"TEST-A",reference:id,participant:"BANK-A",asOf:"2026-01-02T00:00:00Z"};
 const registry={...base,schema:"ipn-portal-lifecycle-status-v1",registryState:"ACTIVE"};
 const att={...base,schema:"ipn-portal-attestation-status-v1",keyId:"key-1",authorityKeyId:"scheme-1",proofDigest:"a".repeat(64),validFrom:"2026-01-01T00:00:00Z",validUntil:"2026-01-03T00:00:00Z",intervalState:"VALID_INTERVAL"};
 assert.deepEqual(parseTracking(registry,"TEST-A",id,"lifecycle").at(-1),["Reported registry state","ACTIVE"]);
 assert.deepEqual(parseTracking(att,"TEST-A",id,"attestation").at(-1),["Validity interval","VALID_INTERVAL"]);
 assert.throws(()=>parseTracking(registry,"OTHER",id,"lifecycle"),ScopeError);
 assert.throws(()=>parseTracking(att,"TEST-A",id,"lifecycle"));
 assert.throws(()=>parseTracking({...att,intervalState:"ACTIVATED"},"TEST-A",id,"attestation"));
 assert.throws(()=>parseTracking({...att,validUntil:att.asOf},"TEST-A",id,"attestation"));
});

test("developer diagnostics are scoped, correlated and not certification",async()=>{
 const {parseDeveloperCheck}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc",p={schema:"ipn-developer-check-v1",scope:"TEST-A",reference:id,kind:"connection",participant:"BANK-A",configuredIngressKey:"key-1",asOf:"2026-01-01T00:00:00Z",outcome:"VERIFIED_DIRECTORY_RESPONSE"};
 assert.equal(parseDeveloperCheck(p,"TEST-A",id,"connection").at(-1)[0],"Result");
 assert.throws(()=>parseDeveloperCheck({...p,outcome:"CERTIFIED"},"TEST-A",id,"connection"));
 assert.throws(()=>parseDeveloperCheck(p,"OTHER",id,"connection"),ScopeError);
 assert.throws(()=>parseDeveloperCheck(p,"TEST-A","12345678-1234-1234-1234-123456789abd","connection"));
 const creds={...p,kind:"credentials",responseKeyId:"response-1",validFrom:"2025-12-31T00:00:00Z",validUntil:"2026-01-02T00:00:00Z",pinState:"VALID_INTERVAL"};
 assert.equal(parseDeveloperCheck(creds,"TEST-A",id,"credentials").at(-1)[1],"VALID_INTERVAL");
 assert.throws(()=>parseDeveloperCheck({...creds,pinState:"ACTIVE"},"TEST-A",id,"credentials"));
 const f=fixture();f.views=["developer"];f.endpoints={developer:{api:"/read/developer-api"}};f.actions={developerCheck:"/developer/check"};
 assert.equal(parseSession(f,base).actions.developerCheck,"/developer/check");
 assert.throws(()=>parseSession({...f,views:["developer","participant"]},base));
});

test("integration evidence preserves failures and skips without declaring certification",async()=>{
 const {parseIntegrationEvidence,INTEGRATION_CHECKS}=await import("./portal-model.mjs");
 const run="12345678-1234-1234-1234-123456789abc";
 const p={schema:"ipn-integration-evidence-v1",scope:"TEST-A",participant:"BANK-A",testNetwork:"isolated-test",build:"a".repeat(40),run,issuer:"review-1",publishedAt:"2026-01-01T00:00:00Z",
 checks:INTEGRATION_CHECKS.map((check,i)=>({check,sha256:"b".repeat(64),tests:3,failures:i===1?1:0,errors:0,skipped:i===2?1:0}))};
 const parsed=parseIntegrationEvidence(p,"TEST-A");
 assert.equal(parsed.checks[0].result,"NO_FAILURES_REPORTED");
 assert.equal(parsed.checks[1].result,"FAILURES_REPORTED");
 assert.equal(parsed.checks[2].result,"SKIPS_REPORTED");
 assert.throws(()=>parseIntegrationEvidence(p,"OTHER"),ScopeError);
 assert.throws(()=>parseIntegrationEvidence({...p,checks:p.checks.slice(1)},"TEST-A"));
 assert.throws(()=>parseIntegrationEvidence({...p,checks:p.checks.map(r=>({...r,tests:0}))},"TEST-A"));
 assert.throws(()=>parseIntegrationEvidence({...p,checks:p.checks.map(r=>({...r,skipped:4}))},"TEST-A"));
});

test("signed network observation preserves unknowns and computes receipt histogram bounds",async()=>{
 const {parseNetworkTelemetry}=await import("./portal-model.mjs");
 const asOf="2026-01-01T00:00:01Z",source={source:"clearing-a",role:"clearing",observedAt:"2026-01-01T00:00:00Z",health:"UP",pool:null,processHistogram:null,receiptWindowSeconds:"10",
 receipts:[{operation:"pacs.008",completed:"20",failed:"1",le_10ms:"5",le_100ms:"19",le_1s:"20",le_3s:"20",le_10s:"20",latency_seconds_sum:"1.2"}]};
 const envelope=s=>({schema:"ipn-portal-observation-v1",scope:"TEST-A",section:"network-telemetry",asOf,dataBase64:btoa(JSON.stringify({schema:"ipn-network-telemetry-v1",startedAt:source.observedAt,sources:[s]}))});
 const result=parseNetworkTelemetry(envelope(source),"TEST-A").sources[0];
 assert.equal(result.receipts[0].rate,"2.00");assert.deepEqual(result.receipts[0].latency,["≤ 100 ms","≤ 100 ms","≤ 1000 ms","≤ 1000 ms"]);
 assert.equal(result.pool,null);
 assert.throws(()=>parseNetworkTelemetry(envelope(source),"OTHER"),ScopeError);
 assert.throws(()=>parseNetworkTelemetry(envelope({...source,health:"UNAVAILABLE"}),"TEST-A"));
 assert.throws(()=>parseNetworkTelemetry(envelope({...source,receipts:[{...source.receipts[0],le_10ms:"21"}]}),"TEST-A"));
});

test("worker telemetry distinguishes clearing occupancy and local authority executor wait",async()=>{
 const {parseNetworkTelemetry}=await import("./portal-model.mjs");
 const asOf="2026-01-01T00:00:01Z",s={source:"worker-a",role:"clearing",observedAt:asOf,health:"UP",pool:null,processHistogram:null,receiptWindowSeconds:null,receipts:[],
 clearingLanes:{configured:"4",active:"2",busyMs:"2000",capacityMs:"4000"}};
 const envelope=s=>({schema:"ipn-portal-observation-v1",scope:"TEST-A",section:"network-telemetry",asOf,dataBase64:btoa(JSON.stringify({schema:"ipn-network-telemetry-v1",startedAt:asOf,sources:[s]}))});
 assert.equal(parseNetworkTelemetry(envelope(s),"TEST-A").sources[0].lanes.occupancy,"50.00%");
 assert.throws(()=>parseNetworkTelemetry(envelope({...s,clearingLanes:{...s.clearingLanes,busyMs:"4001"}}),"TEST-A"));
 const b=["0.001","0.005","0.01","0.025","0.05","0.1","0.25","0.5","1.0","3.0","10.0","+Inf"].map((le,i)=>({le,count:i===0?"0":i<4?"9":"10"}));
 const authority={...s,role:"authority",clearingLanes:null,authorityExecutorWait:b};
 assert.equal(parseNetworkTelemetry(envelope(authority),"TEST-A").sources[0].authorityWait.latency[2],"≤ 50 ms");
 assert.throws(()=>parseNetworkTelemetry(envelope({...authority,role:"gateway"}),"TEST-A"));
});

test("durable observations compute committed posting rate and preserve capped backlog bounds",async()=>{
 const {parseDurableTelemetry}=await import("./portal-model.mjs");
 const from="2026-01-01T00:00:00Z",until="2026-01-01T00:00:10Z",q={count:"11",truncated:true,sampleAgeMs:"4000"};
 const data={schema:"ipn-durable-telemetry-v1",from,until,intervalMs:"10000",postingsBefore:"100",postingsAfter:"125",rowCap:"10",authority:q,dispatch:q,outstanding:{count:"0",truncated:false,sampleAgeMs:null},lockBackends:"2",lockSampleAgeMs:"50"};
 const envelope=r=>({schema:"ipn-portal-observation-v1",scope:"TEST-A",section:"durable-telemetry",asOf:until,dataBase64:btoa(JSON.stringify(r))});
 const v=parseDurableTelemetry(envelope(data),"TEST-A");assert.equal(v.rate,"2.50");assert.equal(v.authority.count,"≥ 11");assert.equal(v.outstanding.age,"Unavailable");
 assert.throws(()=>parseDurableTelemetry(envelope(data),"OTHER"),ScopeError);
 assert.throws(()=>parseDurableTelemetry(envelope({...data,postingsAfter:"99"}),"TEST-A"));
 assert.throws(()=>parseDurableTelemetry(envelope({...data,authority:{...q,truncated:false}}),"TEST-A"));
});

test("Ghana Card redemption inquiry correlates the attempt and never treats authorization as paid",()=>{
 const id="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd";
 const data={claimId:claim,attemptId:id,receiver:"BANK-A",amount:"25.0000",currency:"GHS",route:"LOCAL",state:"AUTHORIZED",usableUntil:"2026-01-01T00:05:00Z",paidAt:null};
 const p=d=>({schema:"ipn-portal-native-inquiry-v1",scope:"TEST-A",kind:"claimStatus",reference:id,nativeStatus:200,asOf:"2026-01-01T00:00:00Z",nativeBodyBase64:btoa(JSON.stringify(d))});
 const fields=parseInquiry("claimStatus",p(data),"TEST-A",id).fields;
 assert.match(fields.find(x=>x[0]==="Meaning")[1],/not paid/);
 const closed=parseInquiry("claimStatus",p({...data,state:"NOT_CREDITED"}),"TEST-A",id);
 assert.match(closed.fields.find(x=>x[0]==="Meaning")[1],/funds remain reserved/);
 const paid=parseInquiry("claimStatus",p({...data,state:"PAID",paidAt:"2026-01-01T00:00:00Z"}),"TEST-A",id);
 assert.match(paid.fields.find(x=>x[0]==="Meaning")[1],/attestation recorded/);
 assert.throws(()=>parseInquiry("claimStatus",p({...data,state:"PAID"}),"TEST-A",id));
 assert.throws(()=>parseInquiry("claimStatus",p({...data,attemptId:claim}),"TEST-A",id));
 assert.throws(()=>parseInquiry("claimStatus",p({...data,state:"NOT_CREDITED",route:"INTERBANK"}),"TEST-A",id));
 assert.throws(()=>parseInquiry("claimStatus",p(data),"OTHER",id),ScopeError);
 assert.throws(()=>parseInquiry("claimStatus",{...p(data),nativeStatus:202},"TEST-A",id));
 const absent={schema:"ipn-portal-inquiry-v1",scope:"TEST-A",kind:"claimStatus",reference:id,asOf:data.usableUntil,outcome:"absent",data:{}};
 assert.deepEqual(parseInquiry("claimStatus",absent,"TEST-A",id).fields,[]);
 assert.throws(()=>parseInquiry("claimStatus",{...absent,outcome:"found",data},"TEST-A",id));
 const f=fixture();f.inquiries={claimStatus:"/inquiry/claimStatus"};
 assert.equal(parseSession(f,base).inquiries.claimStatus,"/inquiry/claimStatus");
 assert.throws(()=>parseSession({...f,views:["developer"],endpoints:{}} ,base));
});

test("platform reads preserve exact statuses and scope without payout authority",async()=>{
 const {parsePlatformStatus}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd",at="2026-01-01T00:00:00Z";
 const payout={claimId:claim,amount:"12.5000",currency:"GHS",expiresAt:at,status:"INTERBANK_SETTLED"};
 const p=(kind,body)=>({schema:"ipn-platform-status-v1",scope:"TEST-A",reference:id,kind,asOf:at,outcome:"found",bodyBase64:btoa(JSON.stringify(body))});
 assert.match(parsePlatformStatus(p("payout",payout),"TEST-A",id,"payout").fields.find(x=>x[0]==="Meaning")[1],/not yet attested/);
 assert.throws(()=>parsePlatformStatus(p("payout",payout),"OTHER",id,"payout"),ScopeError);
 assert.throws(()=>parsePlatformStatus(p("batch",{batchId:claim,items:[{ordinal:1,reference:id,payout}]}),"TEST-A",id,"batch"));
 const fx={quoteId:id,claimId:claim,reference:id,sourceCurrency:"USD",sourceAmount:"2.00",targetCurrency:"GHS",rate:null,grossGhs:null,markupBps:null,markupGhs:null,netGhs:null,expiresAt:null,status:"PENDING_QUOTE"};
 assert.equal(parsePlatformStatus(p("fx",fx),"TEST-A",id,"fx").fields.find(x=>x[0]==="Status")[1],"PENDING_QUOTE");
 assert.throws(()=>parsePlatformStatus(p("fx",{...fx,status:"BOUND"}),"TEST-A",id,"fx"));
 const webhook={eventId:id,claimId:claim,reference:id,kind:"RESERVED",occurredAt:at,attempts:"1",status:"ACKNOWLEDGED",acknowledgedAt:at};
 assert.equal(parsePlatformStatus(p("webhook",webhook),"TEST-A",id,"webhook").fields.find(x=>x[0]==="Delivery state")[1],"ACKNOWLEDGED");
 assert.throws(()=>parsePlatformStatus(p("webhook",{...webhook,acknowledgedAt:null}),"TEST-A",id,"webhook"));
 const s=fixture();s.views=["platform"];s.endpoints={platform:{}};s.actions={platformStatus:"/platform/status"};
 assert.equal(parseSession(s,base).actions.platformStatus,"/platform/status");
 assert.throws(()=>parseSession({...s,views:["platform","participant"]},base));
});

test("FX intake validates exact terms and exclusive session scope",async()=>{
 const {fxRequest,parseFxRequestReceipt}=await import("./portal-model.mjs");
 const quote="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd",ref="12345678-1234-1234-1234-123456789abe";
 const command=fxRequest(quote,claim,ref,"USD","100.01");
 for(const amount of ["0","1e3","-1","1.00001"])assert.throws(()=>fxRequest(quote,claim,ref,"USD",amount));
 assert.throws(()=>fxRequest(quote,claim,ref,"GHS","100"));
 const f={...fixture(),views:["platform"],endpoints:{platform:{}},actions:{platformFxRequest:"/platform/fx/request"}};
 assert.equal(parseSession(f,base).actions.platformFxRequest,"/platform/fx/request");
 assert.throws(()=>parseSession({...f,actions:{...f.actions,platformStatus:"/platform/status"}},base));
 assert.throws(()=>parseSession({...fixture(),actions:f.actions},base));
 const native={quoteId:quote,claimId:claim,reference:ref,sourceCurrency:"USD",targetCurrency:"GHS",sourceAmount:"100.0100",rate:null,grossGhs:null,markupBps:null,markupGhs:null,netGhs:null,expiresAt:null,status:"PENDING_QUOTE"};
 const envelope=d=>({schema:"ipn-platform-status-v1",scope:"TEST-A",reference:quote,kind:"fx",asOf:"2026-12-08T10:00:00Z",outcome:"found",bodyBase64:btoa(JSON.stringify(d))});
 assert.equal(parseFxRequestReceipt(envelope(native),"TEST-A",command).absent,false);
 for(const bad of [{...native,claimId:ref},{...native,sourceAmount:"100.02"},{...native,sourceCurrency:"EUR"}])assert.throws(()=>parseFxRequestReceipt(envelope(bad),"TEST-A",command));
 assert.throws(()=>parseFxRequestReceipt(envelope(native),"TEST-B",command),ScopeError);
});

test("single payout validates exact terms and receipt without identity disclosure",async()=>{
 const {payoutInstruction,parsePayoutReceipt}=await import("./portal-model.mjs");
 const claim="12345678-1234-1234-1234-123456789abc",ref="12345678-1234-1234-1234-123456789abd",expiry="2035-01-01T00:00:00Z";
 const card="GHA-000000000-0";
 assert.equal(payoutInstruction(claim,ref,card,"100.01","REMITTANCE",expiry,""),[claim,ref,card,"100.01","REMITTANCE",expiry,"-"].join("|"));
 for(const amount of ["0","1e3","-1","1.00001"])assert.throws(()=>payoutInstruction(claim,ref,card,amount,"REMITTANCE",expiry,""));
 assert.throws(()=>payoutInstruction(claim,ref,"TEST","100","REMITTANCE",expiry,""));
 assert.throws(()=>payoutInstruction(claim,ref,card,"100","REMITTANCE","2035-02-30T00:00:00Z",""));
 const f={...fixture(),views:["platform"],endpoints:{platform:{}},actions:{platformPayoutSubmit:"/platform/payout/submit"}};
 assert.equal(parseSession(f,base).actions.platformPayoutSubmit,"/platform/payout/submit");
 for(const action of ["platformStatus","platformFxRequest"])assert.throws(()=>parseSession({...f,actions:{...f.actions,[action]:"/other"}},base));
 const native={claimId:claim,amount:"100.0100",currency:"GHS",expiresAt:expiry,status:"PENDING_FUNDING"};
 const envelope=d=>({schema:"ipn-platform-status-v1",scope:"TEST-A",reference:ref,kind:"payout",asOf:"2026-12-08T10:00:00Z",outcome:"found",bodyBase64:btoa(JSON.stringify(d))});
 const result=parsePayoutReceipt(envelope(native),"TEST-A",claim,ref,"100.01",expiry);
 assert.equal(result.absent,false);assert.ok(!JSON.stringify(result).includes(card));
 for(const bad of [{...native,claimId:ref},{...native,amount:"100.02"},{...native,expiresAt:"2035-01-02T00:00:00Z"}])assert.throws(()=>parsePayoutReceipt(envelope(bad),"TEST-A",claim,ref,"100.01",expiry));
 assert.throws(()=>parsePayoutReceipt(envelope(native),"TEST-B",claim,ref,"100.01",expiry),ScopeError);
});

test("batch intake requires unique references and correlates every returned item",async()=>{
 const {batchInstruction,parseBatchSubmitReceipt}=await import("./portal-model.mjs");
 const id=n=>"12345678-1234-1234-1234-"+String(n).padStart(12,"0"),batch=id(1),expiry="2035-01-01T00:00:00Z";
 const row=(claim,ref)=>[claim,ref,"GHA-000000000-0","100.01","REMITTANCE",expiry,"-"].join("|");
 const first=row(id(2),id(3)),second=row(id(4),id(5));
 const parsed=batchInstruction(batch,first+"\n"+second);
 assert.equal(parsed.expected.length,2);assert.ok(!JSON.stringify(parsed.expected).includes("GHA-"));
 assert.throws(()=>batchInstruction(batch,first+"\n"+first));
 assert.throws(()=>batchInstruction(batch,first+"\n"+row(id(6),id(3))));
 assert.throws(()=>batchInstruction(batch,first+"\n".repeat(101)+second));
 const native={batchId:batch,items:parsed.expected.map((e,i)=>({ordinal:i+1,reference:e.ref,payout:{claimId:e.claim,amount:"100.0100",currency:"GHS",expiresAt:expiry,status:"PENDING_FUNDING"}}))};
 const envelope=d=>({schema:"ipn-platform-status-v1",scope:"TEST-A",reference:batch,kind:"batch",asOf:"2026-12-08T10:00:00Z",outcome:"found",bodyBase64:btoa(JSON.stringify(d))});
 assert.equal(parseBatchSubmitReceipt(envelope(native),"TEST-A",batch,parsed.expected).rows.length,2);
 assert.throws(()=>parseBatchSubmitReceipt(envelope({...native,items:native.items.slice(0,1)}),"TEST-A",batch,parsed.expected));
 native.items[1].payout.amount="100.02";assert.throws(()=>parseBatchSubmitReceipt(envelope(native),"TEST-A",batch,parsed.expected));
 const f={...fixture(),views:["platform"],endpoints:{platform:{}},actions:{platformBatchSubmit:"/platform/batch/submit"}};
 assert.equal(parseSession(f,base).actions.platformBatchSubmit,"/platform/batch/submit");
 for(const action of ["platformStatus","platformFxRequest","platformPayoutSubmit"])assert.throws(()=>parseSession({...f,actions:{...f.actions,[action]:"/other"}},base));
});

test("claim result requires signed native envelope, exact request and explicit outcome",async()=>{
 const {parseInquiry}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd",attempt="12345678-1234-1234-1234-123456789abe",asOf="2026-12-08T10:00:00Z";
 const envelope=(d,status=200)=>({schema:"ipn-portal-native-inquiry-v1",scope:"TEST-A",kind:"claimResult",reference:id,asOf,nativeStatus:status,nativeBodyBase64:btoa(JSON.stringify(d))});
 const parse=(d,status=200)=>parseInquiry("claimResult",envelope(d,status),"TEST-A",id);
 const queued={processing:"QUEUED",requestId:id};
 assert.equal(parse(queued,202).fields[1][1],"QUEUED");
 assert.throws(()=>parse(queued,200));
 assert.throws(()=>parse({...queued,requestId:claim},202));
 const redemption={processing:"COMPLETE",requestId:id,operation:"ipn.claim.redeem",outcome:"COMPLETED",error:null,result:{claimId:claim,attemptId:attempt,state:"AUTHORIZED_NOT_PAID",usableUntil:asOf}};
 assert.equal(parse(redemption).attempt,attempt);
 assert.throws(()=>parse({...redemption,result:{...redemption.result,state:"PAID"}}));
 assert.throws(()=>parseInquiry("claimResult",envelope(redemption),"TEST-B",id),ScopeError);
 const lookup={...redemption,operation:"ipn.claim.lookup",result:{lookupId:id,claims:[{claimId:claim,platform:"PLATFORM-A",amount:"100.0000",currency:"GHS",purpose:"REMITTANCE",expiresAt:asOf,intentDigest:"a".repeat(64),rawCard:"hidden"}],nextAfter:null}};
 const result=parse(lookup);
 assert.equal(result.claims.length,1);assert.equal(result.claims[0][0],claim);assert.ok(!JSON.stringify(result).includes("hidden"));assert.ok(!JSON.stringify(result).includes("a".repeat(64)));
 assert.throws(()=>parse({...lookup,result:{...lookup.result,claims:[lookup.result.claims[0],lookup.result.claims[0]]}}));
 const rejected={...redemption,outcome:"REJECTED",error:"evidence_expired",result:null};
 assert.equal(parse(rejected).attempt,undefined);assert.throws(()=>parse({...rejected,result:{}}));
 const credit={...redemption,operation:"ipn.claim.credit.submit",result:{claimId:claim,attemptId:attempt,evidence:id,state:"BENEFICIARY_CREDIT_ATTESTED"}};
 assert.equal(parse(credit).attempt,attempt);
 assert.throws(()=>parseInquiry("claimResult",{schema:"ipn-portal-inquiry-v1",scope:"TEST-A",kind:"claimResult",reference:id,asOf,outcome:"found",data:{} },"TEST-A",id));
});

test("local dispatch summary correlates original attempt and never exposes proof material",async()=>{
 const {parseInquiry}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd",asOf="2026-12-08T10:00:00Z";
 const data={claimId:claim,attemptId:id,receiver:"BANK-A",amount:"100.0000",currency:"GHS",dispatchedAt:asOf,postUntil:null,action:"INQUIRY_ONLY",state:"LOCAL_PENDING"};
 const env=d=>({schema:"ipn-portal-inquiry-v1",scope:"TEST-A",kind:"claimLocalDispatch",reference:id,asOf,outcome:"found",data:d});
 const parse=d=>parseInquiry("claimLocalDispatch",env(d),"TEST-A",id);
 const result=parse({...data,accountDigest:"sensitive"});
 assert.equal(result.attempt,id);assert.ok(!JSON.stringify(result).includes("sensitive"));
 assert.throws(()=>parse({...data,attemptId:claim}));
 assert.throws(()=>parse({...data,action:"POST_ONCE_IF_VERIFIED"}));
 assert.throws(()=>parse({...data,action:"POST_ONCE_IF_VERIFIED",state:"LOCAL_COMPLETED",postUntil:"2026-12-08T10:01:00Z"}));
 assert.throws(()=>parseInquiry("claimLocalDispatch",env(data),"TEST-B",id),ScopeError);
 assert.equal(parse({...data,state:"LOCAL_COMPLETED"}).outcome,"found");
});

test("claim submission only accepts original request reference and correlated receipt",async()=>{
 const {claimSubmissionCommand,parseClaimSubmissionReceipt}=await import("./portal-model.mjs");
 const id="12345678-1234-1234-1234-123456789abc";
 assert.equal(claimSubmissionCommand("redeem",id),"redeem|"+id);
 assert.throws(()=>claimSubmissionCommand("pacs.008",id));
 assert.throws(()=>claimSubmissionCommand("lookup","GHA-000000000-0"));
 const p={schema:"ipn-portal-claim-submission-v1",scope:"TEST-A",action:"redeem",requestId:id,state:"QUEUED"};
 assert.equal(parseClaimSubmissionReceipt(p,"TEST-A","redeem",id),"QUEUED");
 assert.throws(()=>parseClaimSubmissionReceipt({...p,state:"PAID"},"TEST-A","redeem",id));
 assert.throws(()=>parseClaimSubmissionReceipt(p,"TEST-A","lookup",id));
 assert.throws(()=>parseClaimSubmissionReceipt(p,"TEST-B","redeem",id),ScopeError);
});
