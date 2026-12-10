package com.elepay.ipn.iso;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.HardenedXml;
import com.elepay.ipn.kernel.Settings;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

/** Framed transport envelope pairing an ISO 20022 Business Application Header (head.001.001.02)
 * and document under one hybrid signature. */
public final class IsoEnvelope {
    public static final String HEADER="head.001.001.02";
    public static String service(){return Settings.isoBizSvc();}
    private static final String NS="urn:iso:std:iso:20022:tech:xsd:"+HEADER;
    private static final byte[] MAGIC="IPNISO01".getBytes(StandardCharsets.US_ASCII);
    private static final int PREFIX=16, MAX_HEADER=8192;
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private static final Pattern ID=Pattern.compile("[A-Za-z0-9][A-Za-z0-9._/-]{0,34}");
    private static final Set<String> OUTBOUND=Set.of(IsoProfile.STATUS,IsoAccountReports.REPORT,IsoAccountReports.STATEMENT);
    private final IsoProfile profile;

    public record Parts(byte[] header,byte[] document){
        public Parts{header=header.clone();document=document.clone();}
        @Override public byte[] header(){return header.clone();}
        @Override public byte[] document(){return document.clone();}
    }
    public record Header(String from,String to,String businessId,String version,Instant created) {}
    public IsoEnvelope(IsoProfile profile){this.profile=Objects.requireNonNull(profile);Settings.isoBizSvc();}

    public static byte[] pack(byte[] header,byte[] document){
        if(header==null||document==null||header.length==0||header.length>MAX_HEADER||document.length==0||
                document.length>HardenedXml.MAX_MESSAGE_BYTES-PREFIX-header.length)throw invalid();
        return ByteBuffer.allocate(PREFIX+header.length+document.length).put(MAGIC).putInt(header.length)
                .putInt(document.length).put(header).put(document).array();
    }
    public static Parts unpack(byte[] input){
        if(input==null||input.length<PREFIX||input.length>HardenedXml.MAX_MESSAGE_BYTES)throw invalid();
        var b=ByteBuffer.wrap(input.clone());
        for(byte expected:MAGIC)if(b.get()!=expected)throw invalid();
        int h=b.getInt(),d=b.getInt();
        if(h<=0||h>MAX_HEADER||d<=0||h>b.remaining()||d!=b.remaining()-h)throw invalid();
        byte[] header=new byte[h],doc=new byte[d];b.get(header).get(doc);
        return new Parts(header,doc);
    }
    public IsoProfile.Message verify(String operation,String actor,Instant signedAt,byte[] exactSignedBody)
            throws IOException,ParserConfigurationException{
        Parts parts=unpack(exactSignedBody);
        Header h=readHeader(parts.header());
        String version=IsoProfile.versionFor(operation);
        if(!actor.equals(h.from()))throw new ClearingException("bah_sender_mismatch");
        if(!version.equals(h.version()))throw new ClearingException("bah_version_mismatch");
        if(Duration.between(h.created(),signedAt).abs().compareTo(Duration.ofSeconds(Settings.get(Settings.Key.ISO_MAX_SKEW_SECONDS)))>0)
            throw new ClearingException("bah_timestamp");
        IsoProfile.Message message=profile.parse(operation,actor,signedAt,parts.document());
        if(!message.messageId().equals(h.businessId()))throw new ClearingException("bah_message_id_mismatch");
        String target=switch(message){
            case IsoProfile.Credit m -> m.receiver();
            case IsoProfile.PaymentReturn m -> m.receiver();
            case IsoProfile.Cancellation m -> m.receiver();
            case IsoProfile.Resolution m -> m.requester();
            case IsoProfile.RequestToPay m -> m.payer();
            case IsoProfile.RequestDecision m -> m.creditor();
            case IsoProfile.Status ignored -> IsoProfile.SWITCH;
            case IsoProfile.Inquiry ignored -> IsoProfile.SWITCH;
        };
        if(!target.equals(h.to()))throw new ClearingException("bah_recipient_mismatch");
        return message;
    }
    public Header readHeader(byte[] xml)throws IOException,ParserConfigurationException{
        if(xml==null||xml.length>MAX_HEADER)throw invalid();
        try{
            Element root=profile.validate(HEADER,xml).getDocumentElement();
            if(!NS.equals(root.getNamespaceURI())||!"AppHdr".equals(root.getLocalName()))throw invalid();
            // Unsupported copy/related, priority, and embedded XML signatures fail closed.
            allowed(root,"Fr","To","BizMsgIdr","MsgDefIdr","BizSvc","CreDt");
            String from=member(root,"Fr"),to=member(root,"To"),id=text(root,"BizMsgIdr"),version=text(root,"MsgDefIdr");
            if(from.equals(to)||!ID.matcher(id).matches()||!Settings.isoBizSvc().equals(text(root,"BizSvc")))throw invalid();
            return new Header(from,to,id,version,OffsetDateTime.parse(text(root,"CreDt")).toInstant());
        }catch(SAXException|DateTimeParseException e){throw invalid();}
    }
    public static byte[] header(String from,String to,String version,String id,Instant created){
        if(from==null||to==null||!MEMBER.matcher(from).matches()||!MEMBER.matcher(to).matches()||from.equals(to)||
                id==null||!ID.matcher(id).matches()||version==null||!version.matches("[a-z]{4}[.][0-9]{3}[.][0-9]{3}[.][0-9]{2}")||
                created==null)throw invalid();
        return ("<AppHdr xmlns=\""+NS+"\">"+party("Fr",from)+party("To",to)+"<BizMsgIdr>"+id+"</BizMsgIdr>"+
            "<MsgDefIdr>"+version+"</MsgDefIdr><BizSvc>"+Settings.isoBizSvc()+"</BizSvc><CreDt>"+created+"</CreDt></AppHdr>")
            .getBytes(StandardCharsets.UTF_8);
    }
    /** Only generated outbound documents enter here; no external signature is fabricated. */
    public byte[] outbound(String actor,String version,byte[] document)throws IOException,ParserConfigurationException,SAXException{
        if(!OUTBOUND.contains(version))throw invalid();
        Element root=profile.validate(version,document).getDocumentElement();
        Element payload=first(root),group=one(payload,"GrpHdr");
        String id=text(group,"MsgId");
        Instant created=OffsetDateTime.parse(text(group,"CreDtTm")).toInstant();
        if(IsoProfile.STATUS.equals(version)){
            if(!IsoProfile.SWITCH.equals(agent(one(group,"InstgAgt")))||!actor.equals(agent(one(group,"InstdAgt"))))throw invalid();
        }else{
            Element account=one(one(payload,IsoAccountReports.REPORT.equals(version)?"Rpt":"Stmt"),"Acct");
            if(!actor.equals(text(one(one(account,"Id"),"Othr"),"Id")))throw invalid();
        }
        byte[] h=header(IsoProfile.SWITCH,actor,version,id,created);
        readHeader(h);return pack(h,document);
    }
    private static String party(String tag,String actor){
        return "<"+tag+"><FIId><FinInstnId><ClrSysMmbId><MmbId>"+actor+"</MmbId></ClrSysMmbId></FinInstnId></FIId></"+tag+">";
    }
    private static String member(Element root,String name){
        Element p=one(root,name);allowed(p,"FIId");return agent(one(p,"FIId"));
    }
    private static String agent(Element a){
        allowed(a,"FinInstnId");Element f=one(a,"FinInstnId");allowed(f,"ClrSysMmbId");
        Element m=one(f,"ClrSysMmbId");allowed(m,"MmbId");
        String result=text(m,"MmbId");if(!MEMBER.matcher(result).matches())throw invalid();return result;
    }
    private static Element first(Element p){
        Element result=null;
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element e){
            if(result!=null||!Objects.equals(p.getNamespaceURI(),e.getNamespaceURI()))throw invalid();result=e;
        }
        if(result==null)throw invalid();return result;
    }
    private static Element one(Element p,String name){
        Element result=null;
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element e&&
                name.equals(e.getLocalName())&&Objects.equals(p.getNamespaceURI(),e.getNamespaceURI())){
            if(result!=null)throw invalid();result=e;
        }
        if(result==null)throw invalid();return result;
    }
    private static String text(Element p,String name){return one(p,name).getTextContent();}
    private static void allowed(Element p,String... names){
        Set<String> permitted=Set.of(names);
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element e&&
                (!Objects.equals(p.getNamespaceURI(),e.getNamespaceURI())||!permitted.contains(e.getLocalName())))throw invalid();
    }
    private static ClearingException invalid(){return new ClearingException("bah_invalid");}
}
