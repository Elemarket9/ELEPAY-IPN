import test from "node:test";
import assert from "node:assert/strict";
import {sameOriginPath,parseSession,parseSection,cursor,display,filterRows,statesFor} from "./portal-model.mjs";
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
