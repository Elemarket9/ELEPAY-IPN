package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;
import org.xml.sax.SAXException;

/** Internal outbound status report derived exclusively from a committed processing result. */
public final class IsoStatusReports {
    private static final String NS="urn:iso:std:iso:20022:tech:xsd:"+IsoProfile.STATUS;
    private final DataSource source;
    private final IsoProfile profile;
    public IsoStatusReports(DataSource source,IsoProfile profile){
        this.source=Objects.requireNonNull(source);this.profile=Objects.requireNonNull(profile);
    }
    public byte[] envelope(String actor,UUID requestId)throws SQLException,IOException,SAXException,ParserConfigurationException,XMLStreamException{
        return new IsoEnvelope(profile).outbound(actor,IsoProfile.STATUS,report(actor,requestId));
    }
    public byte[] report(String actor,UUID requestId)throws SQLException,IOException,SAXException,ParserConfigurationException,XMLStreamException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(actor==null||requestId==null)throw new ClearingException("invalid_request");
        try(var c=source.getConnection();var p=c.prepareStatement("""
            SELECT r.uetr,r.status,r.processed_at,coalesce(f.original_message_id,b.message_id) AS original_message_id,
                   f.end_to_end_id,coalesce(f.transaction_id,b.return_id) AS transaction_id,j.reason,
                   (b.reverse_transfer IS NOT NULL) AS is_return
            FROM iso_processing_results r JOIN read_iso_inbox(?,?) incoming ON incoming.operation NOT IN ('camt.056','camt.029','pain.013','pain.014')
            LEFT JOIN iso_transfer_reference f ON f.uetr=r.uetr
            LEFT JOIN iso_payment_returns b ON b.reverse_transfer=r.uetr
            JOIN transfers t ON t.id=r.uetr
            LEFT JOIN iso_rejection_reasons j ON j.uetr=r.uetr
            WHERE r.participant=? AND r.request_id=? AND r.error_code IS NULL
              AND (t.sender=r.participant OR t.receiver=r.participant)
              AND (f.uetr IS NOT NULL OR b.reverse_transfer IS NOT NULL)
            """)){
            p.setString(1,actor);p.setObject(2,requestId);p.setString(3,actor);p.setObject(4,requestId);
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("iso_report_not_available");
                String status=r.getString("status"),reason=r.getString("reason");
                if("RJCT".equals(status)&&reason==null)throw new ClearingException("iso_report_reason_missing");
                var out=new ByteArrayOutputStream();
                XMLStreamWriter w=XMLOutputFactory.newFactory().createXMLStreamWriter(out,"UTF-8");
                try{
                    w.writeStartDocument("UTF-8","1.0");
                    w.writeStartElement("","Document",NS);w.writeDefaultNamespace(NS);
                    w.writeStartElement("FIToFIPmtStsRpt");
                    w.writeStartElement("GrpHdr");
                    field(w,"MsgId","S"+requestId.toString().replace("-",""));
                    field(w,"CreDtTm",r.getObject("processed_at",OffsetDateTime.class).format(java.time.format.DateTimeFormatter.ISO_OFFSET_DATE_TIME));
                    agent(w,"InstgAgt",IsoProfile.SWITCH);agent(w,"InstdAgt",actor);
                    w.writeEndElement();
                    w.writeStartElement("TxInfAndSts");w.writeStartElement("OrgnlGrpInf");
                    field(w,"OrgnlMsgId",r.getString("original_message_id"));
                    boolean isReturn=r.getBoolean("is_return");
                    field(w,"OrgnlMsgNmId",isReturn?IsoProfile.RETURN:IsoProfile.CREDIT);w.writeEndElement();
                    if(!isReturn)field(w,"OrgnlEndToEndId",r.getString("end_to_end_id"));
                    field(w,"OrgnlTxId",r.getString("transaction_id"));
                    if(!isReturn)field(w,"OrgnlUETR",r.getObject("uetr",UUID.class).toString());
                    field(w,"TxSts",status);
                    if("RJCT".equals(status)){
                        w.writeStartElement("StsRsnInf");w.writeStartElement("Rsn");
                        field(w,"Cd",reason);w.writeEndElement();w.writeEndElement();
                    }
                    w.writeEndElement();w.writeEndElement();w.writeEndElement();w.writeEndDocument();w.flush();
                }finally{w.close();}
                byte[] xml=out.toByteArray();profile.validate(IsoProfile.STATUS,xml);return xml;
            }
        }
    }
    private static void field(XMLStreamWriter w,String name,String value)throws XMLStreamException{
        w.writeStartElement(name);w.writeCharacters(value);w.writeEndElement();
    }
    private static void agent(XMLStreamWriter w,String role,String actor)throws XMLStreamException{
        w.writeStartElement(role);w.writeStartElement("FinInstnId");w.writeStartElement("ClrSysMmbId");
        field(w,"MmbId",actor);w.writeEndElement();w.writeEndElement();w.writeEndElement();
    }
}
