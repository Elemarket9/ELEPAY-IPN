package com.elepay.ipn;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;
import static com.elepay.ipn.InteropCanonical.Element.*;

/** Canonical <-> pinned ISO 20022 documents. Output is always XSD-validated against the hash-pinned schema
 * before release; input is XSD-validated and checked against a strict element allowlist, so an element the
 * engine cannot carry is rejected rather than ignored. Profile constants (CLRG, SLEV, single transaction)
 * are those of the existing development profile, never per-bank guesses. */
final class Iso20022Translator {
    private static final ZoneId GHANA=ZoneId.of("Africa/Accra");
    private static final String NS="urn:iso:std:iso:20022:tech:xsd:";
    private Iso20022Translator(){}

    record Built(byte[] xml,Set<InteropCanonical.Element> consumed){
        Built{xml=xml.clone();consumed=Set.copyOf(consumed);}
        @Override public byte[] xml(){return xml.clone();}
    }

    static Built build(IsoProfile profile,InteropCanonical c,String isoMessage,String instructing,String instructed){
        if(!InteropCanonical.allowedMessage(c.kind(),isoMessage))throw fail("message_unmapped");
        var used=EnumSet.noneOf(InteropCanonical.Element.class);
        var x=new Xml(c,used);
        String body=switch(isoMessage){
            case IsoProfile.CREDIT -> credit(x,c,instructing,instructed);
            case IsoProfile.STATUS -> status(x,c,instructing,instructed);
            case IsoProfile.INQUIRY -> inquiry(x,c,instructing,instructed);
            case IsoProfile.RETURN -> paymentReturn(x,c,instructing,instructed);
            case IsoProfile.CANCELLATION -> cancellation(x,c,instructing,instructed);
            default -> throw fail("message_unmapped");
        };
        if(isoMessage.equals(IsoProfile.CREDIT)){
            if(!instructing.equals(c.get(DEBTOR_AGENT))||!instructed.equals(c.get(CREDITOR_AGENT)))throw fail("agent_mismatch");
        }else if(!used.isEmpty()){
            // Parties of a referenced payment are bound by the original reference and re-verified by the ledger.
            used.add(DEBTOR_AGENT);used.add(CREDITOR_AGENT);
        }
        byte[] xml=("<Document xmlns=\""+NS+isoMessage+"\">"+body+"</Document>").getBytes(StandardCharsets.UTF_8);
        try{profile.validate(isoMessage,xml);}
        catch(SAXException|IOException|ParserConfigurationException e){throw fail("target_schema_invalid");}
        Iso8583Translator.checkLoss(c,used);
        return new Built(xml,used);
    }

    private static String credit(Xml x,InteropCanonical c,String from,String to){
        String cur=x.req(CURRENCY),amount=x.plain(AMOUNT),day=day(x.req(CREATED_AT));
        String g="<GrpHdr>"+x.tag("MsgId",MESSAGE_ID)+x.tag("CreDtTm",CREATED_AT)+"<NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum>"
            +"<TtlIntrBkSttlmAmt Ccy=\""+cur+"\">"+amount+"</TtlIntrBkSttlmAmt><IntrBkSttlmDt>"+day+"</IntrBkSttlmDt>"
            +"<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",from)+agent("InstdAgt",to)+"</GrpHdr>";
        String t="<CdtTrfTxInf><PmtId>"+x.tag("EndToEndId",END_TO_END_ID)+x.tag("TxId",TRANSACTION_ID)+x.tag("UETR",UETR)+"</PmtId>"
            +x.amount(AMOUNT)+"<ChrgBr>SLEV</ChrgBr><Dbtr>"+x.tag("Nm",DEBTOR_NAME)+"</Dbtr><DbtrAcct><Id><Othr>"+x.tag("Id",DEBTOR_ACCOUNT)+"</Othr></Id></DbtrAcct>"
            +x.agentOf("DbtrAgt",DEBTOR_AGENT)+x.agentOf("CdtrAgt",CREDITOR_AGENT)
            +"<Cdtr>"+x.tag("Nm",CREDITOR_NAME)+"</Cdtr><CdtrAcct><Id><Othr>"+x.tag("Id",CREDITOR_ACCOUNT)+"</Othr></Id></CdtrAcct>"
            +(c.has(REMITTANCE)?"<RmtInf>"+x.tag("Ustrd",REMITTANCE)+"</RmtInf>":"")+"</CdtTrfTxInf>";
        return "<FIToFICstmrCdtTrf>"+g+t+"</FIToFICstmrCdtTrf>";
    }
    private static String status(Xml x,InteropCanonical c,String from,String to){
        String code=x.req(STATUS);x.use(STATUS);
        String reason="";
        if(code.equals("RJCT"))reason="<StsRsnInf><Rsn>"+x.tag("Cd",REASON)+"</Rsn></StsRsnInf>";
        else if(c.has(REASON))throw fail("reason_without_rejection");
        return "<FIToFIPmtStsRpt><GrpHdr>"+x.tag("MsgId",MESSAGE_ID)+x.tag("CreDtTm",CREATED_AT)+agent("InstgAgt",from)+agent("InstdAgt",to)
            +"</GrpHdr><TxInfAndSts>"+x.original()+"<TxSts>"+code+"</TxSts>"+reason+"</TxInfAndSts></FIToFIPmtStsRpt>";
    }
    private static String inquiry(Xml x,InteropCanonical c,String from,String to){
        return "<FIToFIPmtStsReq><GrpHdr>"+x.tag("MsgId",MESSAGE_ID)+x.tag("CreDtTm",CREATED_AT)+agent("InstgAgt",from)+agent("InstdAgt",to)
            +"</GrpHdr><TxInf>"+x.original()+"</TxInf></FIToFIPmtStsReq>";
    }
    private static String paymentReturn(Xml x,InteropCanonical c,String from,String to){
        String cur=x.req(CURRENCY);x.use(CURRENCY);
        String g="<GrpHdr>"+x.tag("MsgId",MESSAGE_ID)+x.tag("CreDtTm",CREATED_AT)+"<NbOfTxs>1</NbOfTxs><CtrlSum>"+x.plain(AMOUNT)+"</CtrlSum><GrpRtr>false</GrpRtr>"
            +"<TtlRtrdIntrBkSttlmAmt Ccy=\""+cur+"\">"+x.plain(AMOUNT)+"</TtlRtrdIntrBkSttlmAmt><IntrBkSttlmDt>"+day(x.req(CREATED_AT))+"</IntrBkSttlmDt>"
            +"<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",from)+agent("InstdAgt",to)+"</GrpHdr>";
        String t="<TxInf>"+x.tag("RtrId",RETURN_ID)+x.original()
            +"<OrgnlIntrBkSttlmAmt Ccy=\""+cur+"\">"+x.plain(ORIGINAL_AMOUNT)+"</OrgnlIntrBkSttlmAmt><RtrdIntrBkSttlmAmt Ccy=\""+cur+"\">"+x.plain(AMOUNT)+"</RtrdIntrBkSttlmAmt>"
            +"<ChrgBr>SLEV</ChrgBr><RtrRsnInf><Rsn>"+x.tag("Cd",REASON)+"</Rsn></RtrRsnInf></TxInf>";
        if(c.amount(AMOUNT).compareTo(c.amount(ORIGINAL_AMOUNT))>0)throw fail("return_exceeds_original");
        return "<PmtRtr>"+g+t+"</PmtRtr>";
    }
    private static String cancellation(Xml x,InteropCanonical c,String from,String to){
        // camt.056 in this profile cancels the whole original; a partial reversal cannot be expressed.
        if(c.has(ORIGINAL_AMOUNT)){
            if(c.amount(ORIGINAL_AMOUNT).compareTo(c.amount(AMOUNT))!=0)throw fail("partial_reversal_unrepresentable");
            x.use(ORIGINAL_AMOUNT);
        }
        String cur=x.req(CURRENCY);x.use(CURRENCY);
        String head="<Assgnmt>"+x.tag("Id",MESSAGE_ID)+"<Assgnr>"+agent("Agt",from)+"</Assgnr><Assgne>"+agent("Agt",to)+"</Assgne>"+x.tag("CreDtTm",CREATED_AT)+"</Assgnmt>";
        String control="<CtrlData><NbOfTxs>1</NbOfTxs><CtrlSum>"+x.plain(AMOUNT)+"</CtrlSum></CtrlData>";
        String tx="<Undrlyg><TxInf>"+x.tag("CxlId",CANCELLATION_ID)+x.original()+"<OrgnlIntrBkSttlmAmt Ccy=\""+cur+"\">"+x.plain(AMOUNT)
            +"</OrgnlIntrBkSttlmAmt><CxlRsnInf><Rsn>"+x.tag("Cd",REASON)+"</Rsn></CxlRsnInf></TxInf></Undrlyg>";
        return "<FIToFIPmtCxlReq>"+head+control+tx+"</FIToFIPmtCxlReq>";
    }

    /** ISO 20022 -> canonical for the 20022->8583 direction. Unknown or unsupported elements fail closed. */
    static InteropCanonical extract(IsoProfile profile,InteropCanonical.Kind kind,String isoMessage,byte[] xml){
        if(!InteropCanonical.allowedMessage(kind,isoMessage))throw fail("message_unmapped");
        Element root;
        try{root=profile.validate(isoMessage,xml).getDocumentElement();}
        catch(SAXException|IOException|ParserConfigurationException e){throw fail("source_schema_invalid");}
        if(!(NS+isoMessage).equals(root.getNamespaceURI())||!"Document".equals(root.getLocalName()))throw fail("source_schema_invalid");
        var c=new InteropCanonical(kind);
        switch(isoMessage){
            case IsoProfile.CREDIT -> {
                Element p=one(root,"FIToFICstmrCdtTrf");allowed(p,"GrpHdr","CdtTrfTxInf");
                Element g=one(p,"GrpHdr");
                allowed(g,"MsgId","CreDtTm","NbOfTxs","CtrlSum","TtlIntrBkSttlmAmt","IntrBkSttlmDt","SttlmInf","InstgAgt","InstdAgt");
                if(!"1".equals(text(g,"NbOfTxs")))throw fail("multiple_transactions_unsupported");
                header(c,g);
                Element t=one(p,"CdtTrfTxInf");
                allowed(t,"PmtId","IntrBkSttlmAmt","IntrBkSttlmDt","ChrgBr","Dbtr","DbtrAcct","DbtrAgt","CdtrAgt","Cdtr","CdtrAcct","RmtInf");
                Element ids=one(t,"PmtId");allowed(ids,"InstrId","EndToEndId","TxId","UETR");
                if(has(ids,"InstrId"))c.preserve("source.InstrId",text(ids,"InstrId"));
                c.put(END_TO_END_ID,text(ids,"EndToEndId"));c.put(TRANSACTION_ID,text(ids,"TxId"));c.put(UETR,text(ids,"UETR"));
                amount(c,one(t,"IntrBkSttlmAmt"),AMOUNT);
                if(!agent(g,"InstgAgt").equals(agent(t,"DbtrAgt"))||!agent(g,"InstdAgt").equals(agent(t,"CdtrAgt")))throw fail("agent_mismatch");
                c.put(DEBTOR_AGENT,agent(t,"DbtrAgt"));c.put(CREDITOR_AGENT,agent(t,"CdtrAgt"));
                party(c,t,"Dbtr",DEBTOR_NAME);party(c,t,"Cdtr",CREDITOR_NAME);
                account(c,t,"DbtrAcct",DEBTOR_ACCOUNT);account(c,t,"CdtrAcct",CREDITOR_ACCOUNT);
                if(has(t,"RmtInf")){
                    Element r=one(t,"RmtInf");allowed(r,"Ustrd");
                    if(children(r,"Ustrd").size()!=1)throw fail("unrepresentable_remittance_structure");
                    c.put(REMITTANCE,text(r,"Ustrd"));
                }
                constants(c,g,t,"TtlIntrBkSttlmAmt");
            }
            case IsoProfile.STATUS -> {
                Element p=one(root,"FIToFIPmtStsRpt");allowed(p,"GrpHdr","TxInfAndSts");
                Element g=one(p,"GrpHdr");allowed(g,"MsgId","CreDtTm","InstgAgt","InstdAgt");header(c,g);
                Element t=one(p,"TxInfAndSts");allowed(t,"StsId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","TxSts","StsRsnInf");
                original(c,t);c.put(STATUS,text(t,"TxSts"));
                if(has(t,"StsRsnInf")){Element i=one(t,"StsRsnInf");allowed(i,"Rsn");Element r=one(i,"Rsn");allowed(r,"Cd");c.put(REASON,text(r,"Cd"));}
            }
            case IsoProfile.INQUIRY -> {
                Element p=one(root,"FIToFIPmtStsReq");allowed(p,"GrpHdr","TxInf");
                Element g=one(p,"GrpHdr");allowed(g,"MsgId","CreDtTm","InstgAgt","InstdAgt");header(c,g);
                Element t=one(p,"TxInf");allowed(t,"StsReqId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR");original(c,t);
            }
            case IsoProfile.RETURN -> {
                Element p=one(root,"PmtRtr");allowed(p,"GrpHdr","TxInf");
                Element g=one(p,"GrpHdr");
                allowed(g,"MsgId","CreDtTm","NbOfTxs","CtrlSum","GrpRtr","TtlRtrdIntrBkSttlmAmt","IntrBkSttlmDt","SttlmInf","InstgAgt","InstdAgt");
                if(!"1".equals(text(g,"NbOfTxs")))throw fail("multiple_transactions_unsupported");
                header(c,g);
                Element t=one(p,"TxInf");
                allowed(t,"RtrId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","OrgnlIntrBkSttlmAmt","RtrdIntrBkSttlmAmt","IntrBkSttlmDt","ChrgBr","RtrRsnInf");
                c.put(RETURN_ID,text(t,"RtrId"));original(c,t);
                amount(c,one(t,"OrgnlIntrBkSttlmAmt"),ORIGINAL_AMOUNT);amount(c,one(t,"RtrdIntrBkSttlmAmt"),AMOUNT);
                Element i=one(t,"RtrRsnInf");allowed(i,"Rsn");Element r=one(i,"Rsn");allowed(r,"Cd");c.put(REASON,text(r,"Cd"));
                if(has(g,"GrpRtr")&&!Set.of("false","0").contains(text(g,"GrpRtr")))throw fail("group_return_unsupported");
                constants(c,g,t,"TtlRtrdIntrBkSttlmAmt");
            }
            case IsoProfile.CANCELLATION -> {
                Element p=one(root,"FIToFIPmtCxlReq");allowed(p,"Assgnmt","CtrlData","Undrlyg");
                Element a=one(p,"Assgnmt");allowed(a,"Id","Assgnr","Assgne","CreDtTm");
                c.put(MESSAGE_ID,text(a,"Id"));created(c,text(a,"CreDtTm"));
                Element tx=one(one(p,"Undrlyg"),"TxInf");
                allowed(tx,"CxlId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","OrgnlIntrBkSttlmAmt","CxlRsnInf");
                c.put(CANCELLATION_ID,text(tx,"CxlId"));original(c,tx);amount(c,one(tx,"OrgnlIntrBkSttlmAmt"),AMOUNT);
                if(has(p,"CtrlData")){
                    Element d=one(p,"CtrlData");allowed(d,"NbOfTxs","CtrlSum");
                    if(!"1".equals(text(d,"NbOfTxs"))||(has(d,"CtrlSum")&&new BigDecimal(text(d,"CtrlSum")).compareTo(c.amount(AMOUNT))!=0))
                        throw fail("control_sum_mismatch");
                }
                Element assigner=one(a,"Assgnr"),assignee=one(a,"Assgne");allowed(assigner,"Agt");allowed(assignee,"Agt");
                c.put(DEBTOR_AGENT,agent(assigner,"Agt"));c.put(CREDITOR_AGENT,agent(assignee,"Agt"));
                Element i=one(tx,"CxlRsnInf");allowed(i,"Rsn");Element r=one(i,"Rsn");allowed(r,"Cd");c.put(REASON,text(r,"Cd"));
            }
            default -> throw fail("message_unmapped");
        }
        return c;
    }

    private static void header(InteropCanonical c,Element g){
        c.put(MESSAGE_ID,text(g,"MsgId"));created(c,text(g,"CreDtTm"));
    }
    /** Full UTC instant; the source text (including its offset) is retained verbatim if it differs. */
    private static void created(InteropCanonical c,String source){
        String v;
        try{v=OffsetDateTime.parse(source).toInstant().toString();}
        catch(java.time.DateTimeException e){throw fail("timestamp_invalid");}
        c.put(CREATED_AT,v);
        if(!v.equals(source))c.preserve("source.CreDtTm",source);
    }
    /** Profile constants and derived values must hold exactly, otherwise information would be lost. */
    private static void constants(InteropCanonical c,Element g,Element t,String totalElement){
        Element s=one(g,"SttlmInf");allowed(s,"SttlmMtd");
        if(!"CLRG".equals(text(s,"SttlmMtd"))||!"SLEV".equals(text(t,"ChrgBr")))throw fail("unrepresentable_settlement_terms");
        BigDecimal amount=c.amount(AMOUNT);
        if(has(g,"CtrlSum")&&new BigDecimal(text(g,"CtrlSum")).compareTo(amount)!=0)throw fail("control_sum_mismatch");
        if(has(g,totalElement)){
            Element total=one(g,totalElement);
            if(!c.get(CURRENCY).equals(total.getAttribute("Ccy"))||new BigDecimal(total.getTextContent()).compareTo(amount)!=0)
                throw fail("control_sum_mismatch");
        }
        String date=has(g,"IntrBkSttlmDt")?text(g,"IntrBkSttlmDt"):has(t,"IntrBkSttlmDt")?text(t,"IntrBkSttlmDt"):null;
        if(has(g,"IntrBkSttlmDt")&&has(t,"IntrBkSttlmDt"))throw fail("source_structure");
        if(date==null||!date.equals(day(c.get(CREATED_AT))))throw fail("unrepresentable_settlement_date");
    }
    private static void original(InteropCanonical c,Element t){
        Element g=one(t,"OrgnlGrpInf");allowed(g,"OrgnlMsgId","OrgnlMsgNmId");
        if(!IsoProfile.CREDIT.equals(text(g,"OrgnlMsgNmId")))throw fail("original_message_unsupported");
        c.put(ORIGINAL_MESSAGE_ID,text(g,"OrgnlMsgId"));c.put(ORIGINAL_END_TO_END_ID,text(t,"OrgnlEndToEndId"));
        c.put(ORIGINAL_TRANSACTION_ID,text(t,"OrgnlTxId"));c.put(ORIGINAL_UETR,text(t,"OrgnlUETR"));
    }
    private static void amount(InteropCanonical c,Element e,InteropCanonical.Element target){
        String cur=e.getAttribute("Ccy");
        c.put(CURRENCY,cur,true);
        try{c.put(target,new BigDecimal(e.getTextContent()).stripTrailingZeros().toPlainString(),true);}
        catch(NumberFormatException x){throw fail("amount_invalid");}
    }
    private static void party(InteropCanonical c,Element t,String name,InteropCanonical.Element target){
        Element p=one(t,name);allowed(p,"Nm");c.put(target,text(p,"Nm"),true);
    }
    private static void account(InteropCanonical c,Element t,String name,InteropCanonical.Element target){
        Element a=one(t,name);allowed(a,"Id");Element id=one(a,"Id");allowed(id,"IBAN","Othr");
        if(has(id,"IBAN")){c.put(target,text(id,"IBAN"),true);c.preserve("source."+target.name()+".scheme","IBAN");}
        else{Element o=one(id,"Othr");allowed(o,"Id");c.put(target,text(o,"Id"),true);}
    }
    private static String agent(Element p,String name){
        Element a=one(p,name);allowed(a,"FinInstnId");Element f=one(a,"FinInstnId");allowed(f,"ClrSysMmbId");
        Element m=one(f,"ClrSysMmbId");allowed(m,"MmbId");return text(m,"MmbId");
    }
    private static String agent(String role,String member){
        if(member==null||!member.matches("[A-Z0-9][A-Z0-9-]{0,31}"))throw fail("agent_invalid");
        return "<"+role+"><FinInstnId><ClrSysMmbId><MmbId>"+member+"</MmbId></ClrSysMmbId></FinInstnId></"+role+">";
    }
    private static String day(String instant){return Instant.parse(instant).atZone(GHANA).toLocalDate().toString();}

    /** Builder that records every canonical element it actually writes. */
    private static final class Xml {
        private final InteropCanonical c;private final Set<InteropCanonical.Element> used;
        Xml(InteropCanonical c,Set<InteropCanonical.Element> used){this.c=c;this.used=used;}
        String req(InteropCanonical.Element e){
            String v=c.get(e);if(v==null)throw fail("missing_element_"+e.name().toLowerCase(java.util.Locale.ROOT));return v;
        }
        void use(InteropCanonical.Element e){req(e);used.add(e);}
        String tag(String name,InteropCanonical.Element e){use(e);return "<"+name+">"+escape(req(e))+"</"+name+">";}
        String agentOf(String role,InteropCanonical.Element e){use(e);return agent(role,req(e));}
        /** Exact currency-scale text; fails rather than rounds. */
        String plain(InteropCanonical.Element e){
            use(e);
            int exp=switch(req(CURRENCY)){case "GHS" -> 2;default -> throw fail("currency_unsupported_by_ledger");};
            try{return new BigDecimal(req(e)).setScale(exp,RoundingMode.UNNECESSARY).toPlainString();}
            catch(ArithmeticException x){throw fail("amount_precision");}
        }
        String amount(InteropCanonical.Element e){
            use(CURRENCY);return "<IntrBkSttlmAmt Ccy=\""+req(CURRENCY)+"\">"+plain(e)+"</IntrBkSttlmAmt>";
        }
        String original(){
            return "<OrgnlGrpInf>"+tag("OrgnlMsgId",ORIGINAL_MESSAGE_ID)+"<OrgnlMsgNmId>"+IsoProfile.CREDIT+"</OrgnlMsgNmId></OrgnlGrpInf>"
                +tag("OrgnlEndToEndId",ORIGINAL_END_TO_END_ID)+tag("OrgnlTxId",ORIGINAL_TRANSACTION_ID)+tag("OrgnlUETR",ORIGINAL_UETR);
        }
    }
    static String escape(String s){
        var b=new StringBuilder(s.length());
        for(int i=0;i<s.length();i++){
            char ch=s.charAt(i);
            switch(ch){case '&'->b.append("&amp;");case '<'->b.append("&lt;");case '>'->b.append("&gt;");
                case '"'->b.append("&quot;");case '\''->b.append("&apos;");default->b.append(ch);}
        }
        return b.toString();
    }
    private static List<Element> children(Element parent,String name){
        var found=new ArrayList<Element>();
        for(Node n=parent.getFirstChild();n!=null;n=n.getNextSibling())
            if(n instanceof Element e&&name.equals(e.getLocalName())&&parent.getNamespaceURI().equals(e.getNamespaceURI()))found.add(e);
        return found;
    }
    private static boolean has(Element p,String name){return !children(p,name).isEmpty();}
    private static Element one(Element p,String name){var xs=children(p,name);if(xs.size()!=1)throw fail("source_structure");return xs.getFirst();}
    private static String text(Element p,String name){return one(p,name).getTextContent();}
    private static void allowed(Element p,String... names){
        Set<String> allow=Set.of(names);
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling())
            if(n instanceof Element e&&(!p.getNamespaceURI().equals(e.getNamespaceURI())||!allow.contains(e.getLocalName())))
                throw fail("unrepresentable_source_element");
    }
    private static ClearingException fail(String code){return new ClearingException("interop_"+code);}
}
