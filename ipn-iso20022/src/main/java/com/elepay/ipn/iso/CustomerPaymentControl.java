package com.elepay.ipn.iso;

import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Settings;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * The signed customer-security supplement of a pacs.008. For BRANCH payments it carries the identity provider's
 * signed result (IdentityAttestation), which the independent authority verifies against the scheme authority;
 * this class only checks its shape. IPN never contacts the national identity authority and never sees card numbers or biometrics.
 */
public final class CustomerPaymentControl {
    private static final String NS="urn:elepay:ipn:customer-security:v1";
    private CustomerPaymentControl(){}
    public record Context(String channel,Instant payeeAdded,String document,UUID verificationRef,Instant verifiedAt,String identityAttestation){}
    static Context parse(Element supplement,Instant created){
        Element envelope=only(supplement,"Envlp",supplement.getNamespaceURI());
        Element security=only(envelope,"CustomerSecurity",NS);
        Map<String,String> fields=new HashMap<>();
        for(Node n=security.getFirstChild();n!=null;n=n.getNextSibling()){
            if(n instanceof Element e){
                if(!NS.equals(e.getNamespaceURI())||e.hasAttributes()||!Set.of("Channel","PayeeAddedAt","VerificationMethod","DocumentType","VerificationRef","VerifiedAt","IdentityAttestation").contains(e.getLocalName()))
                    throw invalid();
                for(Node inner=e.getFirstChild();inner!=null;inner=inner.getNextSibling())if(inner instanceof Element)throw invalid();
                if(fields.putIfAbsent(e.getLocalName(),e.getTextContent())!=null)throw invalid();
            }else if(n.getNodeType()==Node.TEXT_NODE&&!n.getTextContent().isBlank())throw invalid();
        }
        try{
            String channel=fields.get("Channel"),added=fields.get("PayeeAddedAt");
            if(channel==null||added==null||!Set.of("DIGITAL","BRANCH").contains(channel))throw invalid();
            Instant payee="UNKNOWN".equals(added)?null:Instant.parse(added);
            if(payee!=null&&payee.isAfter(created))throw invalid();
            if("DIGITAL".equals(channel)){
                if(fields.size()!=2)throw invalid();
                return new Context(channel,payee,null,null,null,null);
            }
            String attestation=fields.get("IdentityAttestation");
            String method=fields.get("VerificationMethod");
            if(fields.size()!=(attestation==null?6:7)||method==null||!Settings.identityVerificationMethods().contains(method))throw invalid();
            if(attestation!=null&&(attestation.isEmpty()||attestation.length()>com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS*2
                    ||!attestation.matches("[A-Za-z0-9+/=|._-]+")))throw invalid();
            String document=fields.get("DocumentType");
            if(document==null||!Settings.identityDocumentTypes().contains(document))throw invalid();
            UUID ref=UUID.fromString(fields.get("VerificationRef"));
            if(!ref.toString().equals(fields.get("VerificationRef")))throw invalid();
            Instant verified=Instant.parse(fields.get("VerifiedAt"));
            // Freshness (branch_verification_max_age_seconds) is enforced in the database from operator settings.
            if(verified.isAfter(created))throw invalid();
            return new Context(channel,payee,document,ref,verified,attestation);
        }catch(java.time.DateTimeException|IllegalArgumentException|NullPointerException e){throw invalid();}
    }
    private static Element only(Element p,String name,String ns){
        Element result=null;
        for(Node n=p.getFirstChild();n!=null;n=n.getNextSibling()){
            if(n instanceof Element e){
                if(result!=null||!name.equals(e.getLocalName())||!ns.equals(e.getNamespaceURI()))throw invalid();result=e;
            }else if(n.getNodeType()==Node.TEXT_NODE&&!n.getTextContent().isBlank())throw invalid();
        }
        if(result==null)throw invalid();return result;
    }
    static void observe(Connection c,IsoProfile.Credit payment)throws SQLException{
        var x=payment.customerContext();
        try(var p=c.prepareStatement("SELECT customer_observe(?,?,?,?,?,?,?,?,?,?)")){
            p.setString(1,payment.sender());p.setString(2,payment.receiver());p.setObject(3,payment.uetr());
            p.setBigDecimal(4,payment.amount());p.setString(5,payment.debtorAccount());p.setString(6,payment.creditorAccount());
            p.setString(7,x.channel());p.setObject(8,x.payeeAdded()==null?null:OffsetDateTime.ofInstant(x.payeeAdded(),ZoneOffset.UTC));
            p.setObject(9,x.verificationRef());p.setObject(10,x.verifiedAt()==null?null:OffsetDateTime.ofInstant(x.verifiedAt(),ZoneOffset.UTC));
            try{p.execute();}catch(SQLException e){
                if("P3101".equals(e.getSQLState()))throw new ClearingException("branch_identity_verification_required");
                throw e;
            }
        }
    }
    private static ClearingException invalid(){return new ClearingException("customer_security_invalid");}
}
