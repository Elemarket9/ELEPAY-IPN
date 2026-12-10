// Partner-hosted customer journey; no IPN credentials, identity proof or financial authority.
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const money=/^[0-9]{1,16}\.[0-9]{4}$/;
const purposes=new Set(["REMITTANCE","CREATOR_EARNINGS","FREELANCER_EARNINGS","SALARY","MERCHANT_SETTLEMENT","GOVERNMENT_DISBURSEMENT","OTHER_APPROVED_PAYOUT"]);
const states=new Set(["READY","QUEUED","AUTHORIZED","PROCESSING","PAID","NOT_CREDITED","RETURNED","EXPIRED","UNKNOWN","AUTHORIZATION_EXPIRED"]);
const object=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
function requireValue(ok){if(!ok)throw new Error("Invalid institution response");}
function id(v){requireValue(typeof v==="string"&&uuid.test(v));return v;}
function time(v){requireValue(typeof v==="string"&&v.length<=40&&Number.isFinite(Date.parse(v)));return v;}
function amount(v){requireValue(typeof v==="string"&&money.test(v)&&BigInt(v.replace(".",""))>0n);return v;}
function exact(o,keys){requireValue(object(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k)));}
function claim(v){
 exact(v,["claimId","amount","currency","purpose","expiresAt"]);
 requireValue(v.currency==="GHS"&&purposes.has(v.purpose));
 return {claimId:id(v.claimId),amount:amount(v.amount),currency:"GHS",purpose:v.purpose,expiresAt:time(v.expiresAt)};
}
export function parseSession(v){
 exact(v,["schema","scope","asOf","identity","discovery","selection","redemption"]);
 requireValue(v.schema==="ipn-recipient-session-v1"&&["REQUIRED","VERIFIED"].includes(v.identity));
 const scope=id(v.scope),asOf=time(v.asOf);
 let discovery=null,selection=null,redemption=null;
 if(v.identity==="REQUIRED"){requireValue(v.discovery===null&&v.selection===null&&v.redemption===null);}
 else{
  requireValue(object(v.discovery));exact(v.discovery,["requestId","state","claims","more"]);
  const d=v.discovery;
  requireValue(["READY","QUEUED","COMPLETE","UNKNOWN","REJECTED"].includes(d.state)&&Array.isArray(d.claims)&&d.claims.length<=100&&typeof d.more==="boolean");
  requireValue(d.state==="COMPLETE"||(d.claims.length===0&&!d.more));
  const claims=d.claims.map(claim);requireValue(new Set(claims.map(c=>c.claimId)).size===claims.length);
  discovery={requestId:id(d.requestId),state:d.state,claims,more:d.more};
  if(v.selection!==null){
   exact(v.selection,["claimId","destination","ownership"]);
   const s=v.selection;
   requireValue(["REQUIRED","VERIFIED"].includes(s.ownership));
   requireValue(discovery.state==="COMPLETE"&&claims.some(c=>c.claimId===s.claimId));
   if(s.ownership==="VERIFIED"){
    exact(s.destination,["institution","maskedAccount"]);
    requireValue(typeof s.destination.institution==="string"&&/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(s.destination.institution));
    requireValue(typeof s.destination.maskedAccount==="string"&&/^\*{4,12}[0-9]{2,4}$/.test(s.destination.maskedAccount));
   }else requireValue(s.destination===null);
   selection={claimId:id(s.claimId),ownership:s.ownership,destination:s.destination};
  }
  if(v.redemption!==null){
   exact(v.redemption,["requestId","attemptId","claimId","state","paidAt"]);
   const r=v.redemption;
   requireValue(states.has(r.state)&&selection!==null&&selection.ownership==="VERIFIED"&&r.claimId===selection.claimId);
   requireValue(r.state==="PAID"?r.paidAt!==null:r.paidAt===null);
   redemption={requestId:id(r.requestId),attemptId:id(r.attemptId),claimId:id(r.claimId),state:r.state,paidAt:r.paidAt===null?null:time(r.paidAt)};
  }
 }
 return {scope,asOf,identity:v.identity,discovery,selection,redemption};
}
export function command(session,action,selected=null){
 requireValue(session.identity==="VERIFIED");
 const d=session.discovery,r=session.redemption;
 if(action==="discover"){requireValue(d.state==="READY"&&!r&&!session.selection);return {requestId:d.requestId};}
 if(action==="select"){requireValue(d.state==="COMPLETE"&&!r&&d.claims.some(c=>c.claimId===selected));return {claimId:id(selected)};}
 if(action==="redeem"){
  requireValue(r?.state==="READY"&&session.selection?.ownership==="VERIFIED");
  return {requestId:r.requestId,attemptId:r.attemptId,claimId:r.claimId};
 }
 throw new Error("Unknown recipient action");
}
export function correlate(previous,next,action,body){
 requireValue(previous.scope===next.scope);
 if(action==="discover")requireValue(next.discovery?.requestId===body.requestId&&next.discovery.state!=="READY");
 if(action==="select")requireValue(next.selection?.claimId===body.claimId);
 if(action==="redeem")requireValue(next.redemption?.requestId===body.requestId&&next.redemption.attemptId===body.attemptId&&next.redemption.claimId===body.claimId&&next.redemption.state!=="READY");
 return next;
}
export const meaning=Object.freeze({
 READY:"Ready for your confirmation",QUEUED:"Submitted for verification",AUTHORIZED:"Destination authorized; not paid",
 PROCESSING:"Payment processing; credit not yet confirmed",PAID:"Receiving institution has confirmed customer credit",
 NOT_CREDITED:"Not credited — under review",RETURNED:"Payment returned to the funding institution",
 EXPIRED:"Claim expired",UNKNOWN:"Outcome unknown — contact your institution using the original reference",
 AUTHORIZATION_EXPIRED:"Authorization expired — contact your institution; do not submit again"
});
