package com.elepay.ipn.iso;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.HardenedXml;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.Settings;

import java.io.IOException;
import java.math.BigDecimal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

/** Strict, version-pinned ISO 20022 participant profile. */
public final class IsoProfile {
    public static final String CREDIT="pacs.008.001.08", STATUS="pacs.002.001.10", INQUIRY="pacs.028.001.03", RETURN="pacs.004.001.09", CANCELLATION="camt.056.001.08", RESOLUTION="camt.029.001.09", RTP="pain.013.001.07", RTP_STATUS="pain.014.001.07";
    public static final String SWITCH="IPN";
    public static final Set<String> RTP_RJCT_REASONS=Set.of("MS03","AG01","AC04");
    public static final Set<String> RESOLUTION_RJCR_REASONS=Set.of("AGNT","CUST","LEGL","ARDT","NOAS","AM04","AC04");
    public static final Set<String> CANCELLATION_REASONS=Set.of("DUPL","FRAD","TECH","CUST");
    public static final Set<String> RETURN_REASONS=Set.of("AC01","AC04","FOCR","MS03");
    public static final Set<String> STATUS_RJCT_REASONS=Set.of("AC01","AC04","AC06","AG01","AM04","MS03");
    private static final String PREFIX="urn:iso:std:iso:20022:tech:xsd:";
    private static final Pattern ID=Pattern.compile("[A-Za-z0-9][A-Za-z0-9._/-]{0,34}");
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private static final Map<String,String> HASHES=Map.ofEntries(
        Map.entry("pacs.008.001.08","cf048155f70cacd03f1f1dfadf66cba8752be93c249c267351782fd6adb023f7"),
        Map.entry("pacs.002.001.10","d14da6304db5178b1afc7d8ed6cc6073e6e1a143fc79d9ba66d3246d4a654e90"),
        Map.entry("pacs.028.001.03","b683ae636887af4ff9d71e05b95e9a27aa54b96b4cb6d1858adc2e8d23b17499"),
        Map.entry("pacs.004.001.09","e2b13023bed19429bd8347ed9e13d31e6dec33fa4a8ef07dd03138d5442826b9"),
        Map.entry("camt.056.001.08","16691301a355a7b2429d3da1217f2ae646e4ed207618d00832d170b1e2b39e6d"),
        Map.entry("camt.053.001.08","338e9cb0c9989b5181802a7b773eece070d6815fc9d6483ac0579117bc24ccba"),
        Map.entry("head.001.001.02","730d4f342859b57be250b4215973adc36c7e60b0c48f171e1b4b5584dc355247"),
        Map.entry("camt.052.001.08","9bb093a0c39cd278d25b40d9ec8c59d1e8f6ab37536c83b84d41bbf5c7f8bd6c"),
        Map.entry("pain.013.001.07","dc0192e19b35bc61c4f1ca74de1bf2a9c52b0592776a193c9945c072214a2296"),
        Map.entry("pain.014.001.07","6d8303847b8b99e816288ac2227cb74d42ffc4d95c27c91321fc122409d8e3ac"),
        Map.entry(RESOLUTION,"8bb500a648f2e6e1c17fbe4b24620b37de35fc9ef20cbcbdce084bd4db276d57"));
    private final Map<String,HardenedXml> schemas;

    public sealed interface Message permits Credit,Status,Inquiry,PaymentReturn,Cancellation,Resolution,RequestToPay,RequestDecision {
        String messageId(); UUID uetr();
    }
    public record Credit(String messageId,UUID uetr,String sender,String receiver,String debtorAgent,String creditorAgent,
                         String endToEnd,String transactionId,BigDecimal amount,String partyDigest,String debtorAccount,
                         String creditorAccount,CustomerPaymentControl.Context customerContext) implements Message {
        public Credit(String messageId,UUID uetr,String sender,String receiver,String endToEnd,
                      String transactionId,BigDecimal amount,String partyDigest,String debtorAccount,String creditorAccount,
                      CustomerPaymentControl.Context customerContext){
            this(messageId,uetr,sender,receiver,sender,receiver,endToEnd,transactionId,amount,partyDigest,debtorAccount,creditorAccount,customerContext);
        }
    }
    public record Original(String version,String messageId,String endToEnd,String transactionId,UUID uetr) {}
    public record PaymentReturn(String messageId,UUID uetr,Original original,String returnId,String receiver,
                                BigDecimal originalAmount,BigDecimal amount,String reason) implements Message {}
    public record Cancellation(String messageId,UUID uetr,Original original,String cancellationId,
                               String receiver,BigDecimal originalAmount,String reason) implements Message {}
    public record Resolution(String messageId,UUID uetr,Original original,String cancellationId,
                             String requester,BigDecimal originalAmount,String outcome,String reason) implements Message {}
    public record RequestToPay(String messageId,UUID uetr,String payer,String creditor,String paymentInfoId,
                              String endToEnd,BigDecimal amount,String partyDigest,Instant execution,Instant expiry) implements Message {}
    public record RequestDecision(String messageId,UUID uetr,String creditor,String originalMessage,String paymentInfoId,
                                  String endToEnd,String code,String reason) implements Message {}
    public record Status(String messageId,UUID uetr,Original original,String code,String reason) implements Message {}
    public record Inquiry(String messageId,UUID uetr,Original original) implements Message {}

    public IsoProfile() throws IOException,SAXException {
        var loaded=new HashMap<String,HardenedXml>();
        for(var entry:HASHES.entrySet()){
            try(var in=IsoProfile.class.getResourceAsStream("/iso20022/"+entry.getKey()+".xsd")){
                if(in==null)throw new IOException("missing schema "+entry.getKey());
                byte[] bytes=in.readAllBytes();
                if(!digest(bytes).equals(entry.getValue()))throw new IOException("schema digest mismatch: "+entry.getKey());
                loaded.put(entry.getKey(),new HardenedXml(bytes));
            }
        }
        schemas=Map.copyOf(loaded);
    }

    public Document validate(String version,byte[] raw) throws IOException,SAXException,ParserConfigurationException {
        var schema=schemas.get(version);
        if(schema==null)throw new SAXException("unsupported schema version");
        return schema.validate(raw);
    }

    public static String versionFor(String operation){
        return switch(operation){
            case "pacs.008" -> CREDIT;
            case "pacs.002" -> STATUS;
            case "pacs.028" -> INQUIRY;
            case "pacs.004" -> RETURN;
            case "camt.056" -> CANCELLATION;
            case "camt.029" -> RESOLUTION;
            case "pain.013" -> RTP;
            case "pain.014" -> RTP_STATUS;
            default -> throw new ClearingException("unsupported_iso_operation");
        };
    }

    public Message parse(String operation,String actor,Instant signedAt,byte[] raw) throws IOException,ParserConfigurationException {
        String version=versionFor(operation);
        try{
            Element root=validate(version,raw).getDocumentElement();
            String rootName=switch(version){
                case CREDIT -> "FIToFICstmrCdtTrf";
                case STATUS -> "FIToFIPmtStsRpt";
                case RETURN -> "PmtRtr";
                case CANCELLATION -> "FIToFIPmtCxlReq";
                case RESOLUTION -> "RsltnOfInvstgtn";
                case RTP -> "CdtrPmtActvtnReq";
                case RTP_STATUS -> "CdtrPmtActvtnReqStsRpt";
                default -> "FIToFIPmtStsReq";
            };
            if(!PREFIX.concat(version).equals(root.getNamespaceURI())||!"Document".equals(root.getLocalName()))
                throw invalid();
            Element payload=one(root,rootName);
            if(CANCELLATION.equals(version))return cancellation(payload,actor,signedAt);
            if(RESOLUTION.equals(version))return resolution(payload,actor,signedAt);
            Element group=one(payload,"GrpHdr");
            String msg=id(text(group,"MsgId"));
            Instant created=OffsetDateTime.parse(text(group,"CreDtTm")).toInstant();
            if(Duration.between(created,signedAt).abs().compareTo(Duration.ofSeconds(Settings.get(Settings.Key.ISO_MAX_SKEW_SECONDS)))>0)
                throw new ClearingException("iso_timestamp");
            if(RTP.equals(version))return requestToPay(payload,group,msg,actor,created);
            if(RTP_STATUS.equals(version))return requestDecision(payload,group,msg,actor);
            if(!actor.equals(agent(group,"InstgAgt")))throw new ClearingException("iso_actor_mismatch");
            String target=agent(group,"InstdAgt");
            return switch(version){
                case CREDIT -> credit(payload,group,msg,actor,target,created);
                case STATUS -> status(payload,group,msg,target);
                case RETURN -> paymentReturn(payload,group,msg,actor,target,created);
                default -> inquiry(payload,group,msg,target);
            };
        }catch(SAXException | DateTimeParseException e){throw invalid();}
    }

    private static RequestToPay requestToPay(Element payload,Element group,String msg,String actor,Instant created){
        allowed(payload,"GrpHdr","PmtInf");
        allowed(group,"MsgId","CreDtTm","NbOfTxs","CtrlSum","InitgPty");
        if(!"1".equals(text(group,"NbOfTxs"))||!actor.equals(simpleName(group,"InitgPty")))throw invalid();
        Element p=one(payload,"PmtInf");
        allowed(p,"PmtInfId","PmtMtd","ReqdExctnDt","XpryDt","Dbtr","DbtrAcct","DbtrAgt","CdtTrfTx");
        if(!"TRF".equals(text(p,"PmtMtd")))throw invalid();
        Instant execution=instantChoice(p,"ReqdExctnDt"),expiry=instantChoice(p,"XpryDt");
        if(execution.isBefore(created)||!expiry.isAfter(execution)||Duration.between(created,expiry).compareTo(Duration.ofHours(Settings.get(Settings.Key.RTP_MAX_EXPIRY_HOURS)))>0)
            throw invalid();
        Element tx=one(p,"CdtTrfTx");
        allowed(tx,"PmtId","Amt","ChrgBr","CdtrAgt","Cdtr","CdtrAcct");
        String payer=agent(p,"DbtrAgt"),creditor=agent(tx,"CdtrAgt");
        if(!actor.equals(creditor)||payer.equals(creditor)||SWITCH.equals(payer)||SWITCH.equals(creditor)||
                !"SLEV".equals(text(tx,"ChrgBr")))throw invalid();
        Element amountElement=one(tx,"Amt");allowed(amountElement,"InstdAmt");
        BigDecimal amount=money(one(amountElement,"InstdAmt"));
        if(has(group,"CtrlSum")&&Money.parse(text(group,"CtrlSum")).compareTo(amount)!=0)throw invalid();
        Element ids=one(tx,"PmtId");allowed(ids,"EndToEndId","UETR");
        return new RequestToPay(msg,uuid(text(ids,"UETR")),payer,creditor,id(text(p,"PmtInfId")),
                id(text(ids,"EndToEndId")),amount,partyDigest(p,tx),execution,expiry);
    }

    private static RequestDecision requestDecision(Element payload,Element group,String msg,String actor){
        allowed(payload,"GrpHdr","OrgnlGrpInfAndSts","OrgnlPmtInfAndSts");
        allowed(group,"MsgId","CreDtTm","InitgPty","DbtrAgt","CdtrAgt");
        if(!actor.equals(simpleName(group,"InitgPty"))||!actor.equals(agent(group,"DbtrAgt")))throw invalid();
        String creditor=agent(group,"CdtrAgt");
        if(actor.equals(creditor)||SWITCH.equals(creditor))throw invalid();
        Element original=one(payload,"OrgnlGrpInfAndSts");allowed(original,"OrgnlMsgId","OrgnlMsgNmId");
        if(!RTP.equals(text(original,"OrgnlMsgNmId")))throw invalid();
        Element p=one(payload,"OrgnlPmtInfAndSts");allowed(p,"OrgnlPmtInfId","TxInfAndSts");
        Element tx=one(p,"TxInfAndSts");allowed(tx,"OrgnlEndToEndId","OrgnlUETR","TxSts","StsRsnInf");
        String code=text(tx,"TxSts"),reason=null;
        if(!Set.of("ACCP","RJCT","PDNG").contains(code))throw new ClearingException("rtp_status_not_allowed");
        if("RJCT".equals(code)){
            Element info=one(tx,"StsRsnInf");allowed(info,"Rsn");Element rsn=one(info,"Rsn");allowed(rsn,"Cd");
            reason=text(rsn,"Cd");if(!RTP_RJCT_REASONS.contains(reason))throw invalid();
        }else if(has(tx,"StsRsnInf"))throw invalid();
        return new RequestDecision(msg,uuid(text(tx,"OrgnlUETR")),creditor,id(text(original,"OrgnlMsgId")),
                id(text(p,"OrgnlPmtInfId")),id(text(tx,"OrgnlEndToEndId")),code,reason);
    }

    private static Instant instantChoice(Element p,String name){
        Element choice=one(p,name);allowed(choice,"DtTm");
        return OffsetDateTime.parse(text(choice,"DtTm")).toInstant();
    }
    private static String simpleName(Element p,String name){
        Element party=one(p,name);allowed(party,"Nm");String value=text(party,"Nm");nonblank(value);return value;
    }
    private static String simpleAccount(Element p,String name){
        Element account=one(p,name);allowed(account,"Id");Element ident=one(account,"Id");allowed(ident,"Othr");
        Element other=one(ident,"Othr");allowed(other,"Id");return id(text(other,"Id"));
    }
    private static String partyDigest(Element debtor,Element creditor){
        String[] fields={simpleName(debtor,"Dbtr"),simpleAccount(debtor,"DbtrAcct"),
                         simpleName(creditor,"Cdtr"),simpleAccount(creditor,"CdtrAcct")};
        var input=new StringBuilder("IPN-RTP-PARTIES-V1:");
        for(String f:fields)input.append(f.length()).append(':').append(f);
        return digest(input.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    private static String optionalPartyDigest(Element debtor,Element creditor){
        try{return partyDigest(debtor,creditor);}catch(ClearingException e){return null;}
    }

    private static Resolution resolution(Element payload,String actor,Instant signedAt){
        allowed(payload,"Assgnmt","RslvdCase","Sts","CxlDtls");
        Element assignment=one(payload,"Assgnmt");allowed(assignment,"Id","Assgnr","Assgne","CreDtTm");
        String msg=id(text(assignment,"Id"));
        Element assigner=one(assignment,"Assgnr"),assignee=one(assignment,"Assgne");
        allowed(assigner,"Agt");allowed(assignee,"Agt");
        if(!actor.equals(agent(assigner,"Agt")))throw new ClearingException("iso_actor_mismatch");
        String requester=agent(assignee,"Agt");
        if(actor.equals(requester)||SWITCH.equals(requester))throw invalid();
        Instant created=OffsetDateTime.parse(text(assignment,"CreDtTm")).toInstant();
        if(Duration.between(created,signedAt).abs().compareTo(Duration.ofSeconds(Settings.get(Settings.Key.ISO_MAX_SKEW_SECONDS)))>0)throw new ClearingException("iso_timestamp");
        Element resolved=one(payload,"RslvdCase");allowed(resolved,"Id","Cretr");
        Element creator=one(resolved,"Cretr");allowed(creator,"Agt");
        if(!requester.equals(agent(creator,"Agt")))throw invalid();
        String cancellationId=id(text(resolved,"Id"));
        Element status=one(payload,"Sts");allowed(status,"Conf");
        String outcome=text(status,"Conf"),expected=switch(outcome){
            case "CNCL" -> "ACCR";case "RJCR" -> "RJCR";case "PDCR" -> "PDCR";default -> throw invalid();
        };
        // One case, one underlying transaction, no corrective money movement.
        Element details=one(payload,"CxlDtls");allowed(details,"TxInfAndSts");
        Element tx=one(details,"TxInfAndSts");
        allowed(tx,"OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","TxCxlSts","CxlStsRsnInf","OrgnlIntrBkSttlmAmt");
        Original original=original(tx);
        if(!CREDIT.equals(original.version())||!expected.equals(text(tx,"TxCxlSts")))throw invalid();
        String reason=null;
        if("RJCR".equals(outcome)){
            Element info=one(tx,"CxlStsRsnInf");allowed(info,"Rsn");
            Element rsn=one(info,"Rsn");allowed(rsn,"Cd");
            reason=text(rsn,"Cd");
            if(!RESOLUTION_RJCR_REASONS.contains(reason))throw invalid();
        }else if(has(tx,"CxlStsRsnInf"))throw invalid();
        return new Resolution(msg,original.uetr(),original,cancellationId,requester,
                money(one(tx,"OrgnlIntrBkSttlmAmt")),outcome,reason);
    }

    private static Cancellation cancellation(Element payload,String actor,Instant signedAt){
        allowed(payload,"Assgnmt","CtrlData","Undrlyg");
        Element assignment=one(payload,"Assgnmt");
        allowed(assignment,"Id","Assgnr","Assgne","CreDtTm");
        String msg=id(text(assignment,"Id"));
        Element assigner=one(assignment,"Assgnr"),assignee=one(assignment,"Assgne");
        allowed(assigner,"Agt");allowed(assignee,"Agt");
        if(!actor.equals(agent(assigner,"Agt")))throw new ClearingException("iso_actor_mismatch");
        String target=agent(assignee,"Agt");
        if(actor.equals(target)||SWITCH.equals(target))throw invalid();
        Instant created=OffsetDateTime.parse(text(assignment,"CreDtTm")).toInstant();
        if(Duration.between(created,signedAt).abs().compareTo(Duration.ofSeconds(Settings.get(Settings.Key.ISO_MAX_SKEW_SECONDS)))>0)
            throw new ClearingException("iso_timestamp");
        Element underlying=one(payload,"Undrlyg");allowed(underlying,"TxInf");
        Element tx=one(underlying,"TxInf");
        allowed(tx,"CxlId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","OrgnlIntrBkSttlmAmt","CxlRsnInf");
        Original original=original(tx);
        if(!CREDIT.equals(original.version()))throw invalid();
        BigDecimal amount=money(one(tx,"OrgnlIntrBkSttlmAmt"));
        if(has(payload,"CtrlData")){
            Element control=one(payload,"CtrlData");allowed(control,"NbOfTxs","CtrlSum");
            if(!"1".equals(text(control,"NbOfTxs")))throw invalid();
            if(has(control,"CtrlSum")&&Money.parse(text(control,"CtrlSum")).compareTo(amount)!=0)throw invalid();
        }
        Element info=one(tx,"CxlRsnInf");allowed(info,"Rsn");
        Element rsn=one(info,"Rsn");allowed(rsn,"Cd");
        String reason=text(rsn,"Cd");
        if(!CANCELLATION_REASONS.contains(reason))throw invalid();
        return new Cancellation(msg,original.uetr(),original,id(text(tx,"CxlId")),target,amount,reason);
    }

    private static Credit credit(Element payload,Element group,String msg,String actor,String target,Instant created){
        allowed(payload,"GrpHdr","CdtTrfTxInf","SplmtryData");
        allowed(group,"MsgId","CreDtTm","NbOfTxs","CtrlSum","TtlIntrBkSttlmAmt","IntrBkSttlmDt","SttlmInf","InstgAgt","InstdAgt");
        if(!"1".equals(text(group,"NbOfTxs"))||actor.equals(target)||SWITCH.equals(target))throw invalid();
        Element settlement=one(group,"SttlmInf");
        allowed(settlement,"SttlmMtd");
        if(!"CLRG".equals(text(settlement,"SttlmMtd")))throw invalid();
        Element tx=one(payload,"CdtTrfTxInf");
        allowed(tx,"PmtId","IntrBkSttlmAmt","IntrBkSttlmDt","ChrgBr","InstgAgt","InstdAgt","Dbtr","DbtrAcct",
                "DbtrAgt","CdtrAgt","Cdtr","CdtrAcct","RmtInf");
        String debtorAgent=agent(tx,"DbtrAgt"),creditorAgent=agent(tx,"CdtrAgt");
        if(!"SLEV".equals(text(tx,"ChrgBr"))||SWITCH.equals(debtorAgent)||SWITCH.equals(creditorAgent)||debtorAgent.equals(creditorAgent))
            throw invalid();
        // Repository InstructingAgentRule and InstructedAgentRule: group agents exclude transaction agents.
        if(has(tx,"InstgAgt")||has(tx,"InstdAgt"))throw invalid();
        BigDecimal amount=money(one(tx,"IntrBkSttlmAmt"));
        if(has(group,"CtrlSum")&&Money.parse(text(group,"CtrlSum")).compareTo(amount)!=0)throw invalid();
        if(has(group,"TtlIntrBkSttlmAmt")&&(!has(group,"IntrBkSttlmDt")||money(one(group,"TtlIntrBkSttlmAmt")).compareTo(amount)!=0))throw invalid();
        // Repository requires exactly one settlement-date level.
        if(has(group,"IntrBkSttlmDt")==has(tx,"IntrBkSttlmDt"))throw invalid();
        String day=created.atZone(Settings.settlementZone()).toLocalDate().toString();
        if(has(group,"IntrBkSttlmDt")&&!day.equals(text(group,"IntrBkSttlmDt")))throw invalid();
        if(has(tx,"IntrBkSttlmDt")&&!day.equals(text(tx,"IntrBkSttlmDt")))throw invalid();
        for(String party:List.of("Dbtr","Cdtr"))nonblank(text(one(tx,party),"Nm"));
        for(String acct:List.of("DbtrAcct","CdtrAcct")){
            Element ident=one(one(tx,acct),"Id");
            if(has(ident,"IBAN"))nonblank(text(ident,"IBAN"));else nonblank(text(one(ident,"Othr"),"Id"));
        }
        Element ids=one(tx,"PmtId");
        allowed(ids,"InstrId","EndToEndId","TxId","UETR");
        return new Credit(msg,uuid(text(ids,"UETR")),actor,target,debtorAgent,creditorAgent,id(text(ids,"EndToEndId")),id(text(ids,"TxId")),amount,optionalPartyDigest(tx,tx),accountKey(tx,"DbtrAcct"),accountKey(tx,"CdtrAcct"),CustomerPaymentControl.parse(one(payload,"SplmtryData"),created));
    }

    private static String accountKey(Element tx,String name){
        Element account=one(tx,name);allowed(account,"Id");Element ident=one(account,"Id");
        if(has(ident,"IBAN")){
            allowed(ident,"IBAN");String iban=text(ident,"IBAN");
            if(!iban.matches("[A-Z0-9]{15,34}"))throw invalid();
            return "IBAN:"+iban;
        }
        return "LOCAL:"+simpleAccount(tx,name);
    }
    private static PaymentReturn paymentReturn(Element payload,Element group,String msg,String actor,String target,Instant created){
        allowed(payload,"GrpHdr","TxInf");
        allowed(group,"MsgId","CreDtTm","NbOfTxs","CtrlSum","GrpRtr","TtlRtrdIntrBkSttlmAmt","IntrBkSttlmDt","SttlmInf","InstgAgt","InstdAgt");
        if(!"1".equals(text(group,"NbOfTxs"))||actor.equals(target)||SWITCH.equals(target))throw invalid();
        if(has(group,"GrpRtr")&&!Set.of("false","0").contains(text(group,"GrpRtr")))throw invalid();
        Element settlement=one(group,"SttlmInf");allowed(settlement,"SttlmMtd");
        if(!"CLRG".equals(text(settlement,"SttlmMtd")))throw invalid();
        Element tx=one(payload,"TxInf");
        allowed(tx,"RtrId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","OrgnlIntrBkSttlmAmt",
                "RtrdIntrBkSttlmAmt","IntrBkSttlmDt","ChrgBr","RtrRsnInf");
        Original original=original(tx);
        if(!CREDIT.equals(original.version())||!"SLEV".equals(text(tx,"ChrgBr")))throw invalid();
        BigDecimal amount=money(one(tx,"RtrdIntrBkSttlmAmt")),originalAmount=money(one(tx,"OrgnlIntrBkSttlmAmt"));
        if(amount.compareTo(originalAmount)>0)throw invalid();
        if(has(group,"CtrlSum")&&Money.parse(text(group,"CtrlSum")).compareTo(amount)!=0)throw invalid();
        if(has(group,"TtlRtrdIntrBkSttlmAmt")&&money(one(group,"TtlRtrdIntrBkSttlmAmt")).compareTo(amount)!=0)throw invalid();
        if(has(group,"IntrBkSttlmDt")==has(tx,"IntrBkSttlmDt"))throw invalid();
        String day=created.atZone(Settings.settlementZone()).toLocalDate().toString();
        if(!day.equals(has(group,"IntrBkSttlmDt")?text(group,"IntrBkSttlmDt"):text(tx,"IntrBkSttlmDt")))throw invalid();
        Element info=one(tx,"RtrRsnInf");allowed(info,"Rsn");
        Element rsn=one(info,"Rsn");allowed(rsn,"Cd");
        String reason=text(rsn,"Cd");
        if(!RETURN_REASONS.contains(reason))throw invalid();
        return new PaymentReturn(msg,original.uetr(),original,id(text(tx,"RtrId")),target,originalAmount,amount,reason);
    }

    private static Status status(Element payload,Element group,String msg,String target){
        if(!SWITCH.equals(target))throw invalid();
        allowed(group,"MsgId","CreDtTm","InstgAgt","InstdAgt");
        allowed(payload,"GrpHdr","TxInfAndSts");
        Element tx=one(payload,"TxInfAndSts");
        allowed(tx,"StsId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR","TxSts","StsRsnInf");
        Original original=original(tx);
        String code=text(tx,"TxSts"),reason=null;
        // ACSP is a receiver commitment only in this development scheme. ACSC is switch-only.
        if(!Set.of("ACSP","RJCT","ACTC","ACCP","PDNG").contains(code))throw new ClearingException("iso_status_not_allowed");
        if("RJCT".equals(code)){
            Element info=one(tx,"StsRsnInf");allowed(info,"Rsn");
            reason=text(one(info,"Rsn"),"Cd");
            if(!STATUS_RJCT_REASONS.contains(reason))throw invalid();
        }else if(has(tx,"StsRsnInf"))throw invalid();
        return new Status(msg,original.uetr(),original,code,reason);
    }

    private static Inquiry inquiry(Element payload,Element group,String msg,String target){
        if(!SWITCH.equals(target))throw invalid();
        allowed(group,"MsgId","CreDtTm","InstgAgt","InstdAgt");
        allowed(payload,"GrpHdr","TxInf");
        Element tx=one(payload,"TxInf");
        allowed(tx,"StsReqId","OrgnlGrpInf","OrgnlEndToEndId","OrgnlTxId","OrgnlUETR");
        Original original=original(tx);
        return new Inquiry(msg,original.uetr(),original);
    }

    private static Original original(Element tx){
        Element grp=one(tx,"OrgnlGrpInf");allowed(grp,"OrgnlMsgId","OrgnlMsgNmId");
        String version=text(grp,"OrgnlMsgNmId"),msg=id(text(grp,"OrgnlMsgId")),transaction=id(text(tx,"OrgnlTxId"));
        if(CREDIT.equals(version))return new Original(version,msg,id(text(tx,"OrgnlEndToEndId")),transaction,uuid(text(tx,"OrgnlUETR")));
        // Returns have RtrId, not a new UETR. Reference the return message and RtrId only.
        if(RETURN.equals(version)&&!has(tx,"OrgnlEndToEndId")&&!has(tx,"OrgnlUETR"))
            return new Original(version,msg,null,transaction,null);
        throw invalid();
    }

    private static String agent(Element parent,String name){
        Element a=one(parent,name);allowed(a,"FinInstnId");
        Element fi=one(a,"FinInstnId");allowed(fi,"ClrSysMmbId");
        Element mem=one(fi,"ClrSysMmbId");allowed(mem,"MmbId");
        String value=text(mem,"MmbId");
        if(!MEMBER.matcher(value).matches())throw invalid();
        return value;
    }
    private static BigDecimal money(Element e){
        if(!Settings.settlementCurrency().equals(e.getAttribute("Ccy")))throw new ClearingException("iso_currency");
        BigDecimal amount=Money.parse(e.getTextContent());
        // Validate against configured ISO 4217 minor units; internal ledger retains four decimal places.
        try{amount.movePointRight(Settings.currencyMinorUnits()).toBigIntegerExact();}
        catch(ArithmeticException precision){throw new ClearingException("iso_currency_precision");}
        return amount;
    }
    private static UUID uuid(String value){
        try{UUID id=UUID.fromString(value);
            if(!id.toString().equals(value)||id.version()!=4||id.variant()!=2)throw invalid();
            return id;
        }catch(IllegalArgumentException e){throw invalid();}
    }
    private static String id(String s){if(!ID.matcher(s).matches())throw invalid();return s;}
    private static void nonblank(String s){if(s.isBlank())throw invalid();}
    private static List<Element> children(Element parent,String name){
        var found=new ArrayList<Element>();
        for(Node n=parent.getFirstChild();n!=null;n=n.getNextSibling())
            if(n instanceof Element e&&name.equals(e.getLocalName())&&parent.getNamespaceURI().equals(e.getNamespaceURI()))found.add(e);
        return found;
    }
    private static boolean has(Element p,String name){return !children(p,name).isEmpty();}
    private static Element one(Element p,String name){
        var xs=children(p,name);if(xs.size()!=1)throw invalid();return xs.getFirst();
    }
    private static String text(Element p,String name){return one(p,name).getTextContent();}
    private static void allowed(Element p,String... names){
        Set<String> allow=Set.of(names);
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling())
            if(n instanceof Element e&&(!p.getNamespaceURI().equals(e.getNamespaceURI())||!allow.contains(e.getLocalName())))throw invalid();
    }
    private static ClearingException invalid(){return new ClearingException("iso_profile_invalid");}
    public static String digest(byte[] bytes){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
}
