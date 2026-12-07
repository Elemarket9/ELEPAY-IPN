"use strict";
(() => {
 const $=id=>document.getElementById(id);
 let view="participant",snapshot=null,source="No data loaded";
 const titles={participant:"Institution overview",operator:"Network operations",oversight:"Oversight and reconciliation",developer:"Developer integration"};
 const endpoints=[
 ["POST /v1/messages","pacs.008 / pacs.002 / pacs.028 / pacs.004","Submit native ISO envelope; 202 is admission"],
 ["POST /v1/requests/status","ipn.status","Resolve original request UUID"],
 ["POST /v1/events","ipn.events","Participant-scoped durable cursor"],
 ["POST /v1/delivery","ipn.delivery","Receiver pulls original envelope"],
 ["POST /v1/liquidity","ipn.liquidity","Participant liquidity"],
 ["POST /v1/risk/customer-alerts","ipn.customer.alerts","Review queue"],
 ["POST /v1/risk/customer-review","ipn.customer.review","Dedicated sending-bank authorization"],
 ["POST /v1/finality","ipn.finality","Core finality evidence"],
 ["POST /v1/settlement-proof","ipn.settlement.proof","Independent bank verification"],
 ["POST /v1/cop/request","ipn.cop.request","Payee name lookup"]];
 const demo={schema:"ipn-portal-preview-v1",kind:"demo",participant:"SIM-BANK-A",asOf:"2026-12-07T12:00:00Z",
 liquidity:{available:"84750000.0000",reserved:"15250000.0000",openTransfers:3},network:{liquidity:"5000000000.0000",online:4,total:5},
 events:[{sequence:1,transferId:"SIM-001",kind:"RESERVED",amount:"450000.0000"},{sequence:2,transferId:"SIM-002",kind:"SETTLED",amount:"120000.0000"}],
 alerts:[{transferId:"SIM-001",reason:"NEW_PAYEE",amount:"450000.0000",reviewState:"PENDING"}],
 participants:[{id:"SIM-BANK-A",name:"Synthetic Bank A",status:"ACTIVE"},{id:"SIM-FINTECH",name:"Synthetic fintech",status:"ACTIVE"},{id:"SIM-BANK-B",name:"Synthetic Bank B",status:"ISOLATED"}],
 reconciliation:[{check:"Synthetic journal comparison",status:"DEMO ONLY",detail:"No live reconciliation performed"}]};
 function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;}
 function card(label,value){const d=el("div",undefined,"card");d.append(el("small",label),el("strong",value??"Unavailable"));$("cards").append(d);}
 function panel(title,columns,rows){const p=el("div",undefined,"panel");p.append(el("h2",title));if(!rows?.length){p.append(el("p","No data available."));$("content").append(p);return;}
 const t=el("table"),head=el("thead"),hr=el("tr"),body=el("tbody");columns.forEach(c=>hr.append(el("th",c)));head.append(hr);t.append(head);
 rows.forEach(row=>{const tr=el("tr");row.forEach(v=>tr.append(el("td",v??"—")));body.append(tr);});t.append(body);p.append(t);$("content").append(p);}
 function amount(v){return typeof v==="string"&&/^[0-9]+\.[0-9]{4}$/.test(v)?"GHS "+v:"Unavailable";}
 function str(v){return typeof v==="string"?v.slice(0,256):typeof v==="number"&&Number.isSafeInteger(v)?String(v):"—";}
 function rows(key,fields){return Array.isArray(snapshot?.[key])?snapshot[key].slice(0,500).filter(x=>x&&typeof x==="object").map(x=>fields.map(f=>str(x[f]))):[];}
 function render(){ $("heading").textContent=titles[view];$("notice").textContent=source+(snapshot?" · as of "+str(snapshot.asOf):"")+" · read-only; not authoritative";
 $("cards").replaceChildren();$("content").replaceChildren();document.querySelectorAll("[data-view]").forEach(b=>b.setAttribute("aria-current",String(b.dataset.view===view)));
 if(view==="developer"){panel("Native API contract",["Endpoint","Signed operation","Purpose"],endpoints);panel("Integration gates",["Gate","Requirement"],[["Transport","TLS 1.3, mutual certificate, dual signatures"],["Retry","Persist exact envelope; resolve ambiguous admission before a new payment"],["Settlement","Verify independent bank-side proof"],["Certification","External institutional acceptance required"]]);return;}
 if(view==="participant"){card("Participant",snapshot?.participant);card("Available",amount(snapshot?.liquidity?.available));card("Reserved",amount(snapshot?.liquidity?.reserved));card("Open transfers",str(snapshot?.liquidity?.openTransfers));panel("Participant events",["Sequence","Transfer","Kind","Amount GHS"],rows("events",["sequence","transferId","kind","amount"]));panel("Fraud review queue (read-only)",["Transfer","Reason","Amount GHS","Review state"],rows("alerts",["transferId","reason","amount","reviewState"]));}
 if(view==="operator"){card("Network liquidity",amount(snapshot?.network?.liquidity));card("Online participants",str(snapshot?.network?.online));card("Total participants",str(snapshot?.network?.total));panel("Participant health",["ID","Institution","State"],rows("participants",["id","name","status"]));}
 if(view==="oversight"){panel("Reconciliation evidence",["Check","Status","Detail"],rows("reconciliation",["check","status","detail"]));}
 }
 document.querySelectorAll("[data-view]").forEach(b=>b.addEventListener("click",()=>{view=b.dataset.view;render();}));
 $("demo").addEventListener("click",()=>{snapshot=demo;source="SYNTHETIC DEMONSTRATION";render();});
 $("clear").addEventListener("click",()=>{snapshot=null;source="No data loaded";$("snapshot").value="";render();});
 $("snapshot").addEventListener("change",async()=>{snapshot=null;source="No data loaded";render();try{const f=$("snapshot").files[0];if(!f||f.size>1024*1024)throw Error("size");const j=JSON.parse(await f.text());if(!j||j.schema!=="ipn-portal-preview-v1"||Array.isArray(j))throw Error("schema");snapshot=j;source="UNVERIFIED LOCAL IMPORT";}catch{source="Import rejected";}render();});
 render();
})();