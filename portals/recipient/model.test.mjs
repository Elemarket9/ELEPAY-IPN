import test from "node:test";
import assert from "node:assert/strict";
import {parseSession,command,correlate,meaning} from "./model.mjs";
const ids=Array.from({length:5},(_,i)=>"12345678-1234-1234-1234-123456789ab"+i),[scope,lookup,claim,request,attempt]=ids;
const stamp="2026-12-08T10:00:00Z";
const initial=()=>({schema:"ipn-recipient-session-v1",scope,asOf:stamp,identity:"VERIFIED",discovery:{requestId:lookup,state:"READY",claims:[],more:false},selection:null,redemption:null});
const discovered=()=>({...initial(),discovery:{requestId:lookup,state:"COMPLETE",claims:[{claimId:claim,amount:"100.0100",currency:"GHS",purpose:"REMITTANCE",expiresAt:stamp}],more:false}});
const ready=()=>({...discovered(),selection:{claimId:claim,ownership:"VERIFIED",destination:{institution:"BANK-A",maskedAccount:"****1234"}},redemption:{requestId:request,attemptId:attempt,claimId:claim,state:"READY",paidAt:null}});
test("unverified identity cannot discover or access data",()=>{
 const s={...initial(),identity:"REQUIRED",discovery:null};
 assert.throws(()=>command(parseSession(s),"discover"));
 assert.throws(()=>parseSession({...s,discovery:initial().discovery}));
});
test("discovery, selection and independently verified ownership gate redemption",()=>{
 assert.deepEqual(command(parseSession(initial()),"discover"),{requestId:lookup});
 assert.deepEqual(command(parseSession(discovered()),"select",claim),{claimId:claim});
 assert.throws(()=>command(parseSession(discovered()),"redeem"));
 assert.throws(()=>parseSession({...ready(),selection:{claimId:claim,ownership:"REQUIRED",destination:null}}));
 assert.deepEqual(command(parseSession(ready()),"redeem"),{requestId:request,attemptId:attempt,claimId:claim});
});
test("rejects extra personal data and malformed monetary fields",()=>{
 const s=ready();s.selection.destination.accountNumber="123456789";
 assert.throws(()=>parseSession(s));
 const d=discovered();d.discovery.claims[0].amount="1e2";assert.throws(()=>parseSession(d));
 const e=discovered();e.discovery.claims.push(e.discovery.claims[0]);assert.throws(()=>parseSession(e));
});
test("redemption correlation and no resubmit after queue or uncertain state",()=>{
 const s=parseSession(ready()),body=command(s,"redeem");
 for(const state of ["QUEUED","AUTHORIZED","PROCESSING","UNKNOWN","NOT_CREDITED"]){
  const next=ready();next.redemption.state=state;
  const parsed=parseSession(next);assert.equal(correlate(s,parsed,"redeem",body),parsed);
  assert.throws(()=>command(parsed,"redeem"));
 }
 const foreign=ready();foreign.scope=claim;foreign.redemption.state="QUEUED";
 assert.throws(()=>correlate(s,parseSession(foreign),"redeem",body));
 assert.throws(()=>correlate(s,s,"redeem",body));
 const other=ready();other.redemption.requestId=lookup;other.redemption.state="QUEUED";
 assert.throws(()=>correlate(s,parseSession(other),"redeem",body));
});
test("only attested credit state carries paid time",()=>{
 const s=ready();s.redemption.state="PAID";assert.throws(()=>parseSession(s));
 s.redemption.paidAt=stamp;assert.equal(parseSession(s).redemption.state,"PAID");
 s.redemption.state="PROCESSING";assert.throws(()=>parseSession(s));
 assert.match(meaning.AUTHORIZED,/not paid/);
});
