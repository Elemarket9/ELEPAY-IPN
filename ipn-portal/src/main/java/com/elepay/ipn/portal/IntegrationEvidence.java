package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

/** Observational test evidence only. No payment, certification grant or production admission authority. */
public final class IntegrationEvidence {
    private IntegrationEvidence(){}
    public static final List<String> CHECKS=List.of("authentication","signatures","replay","payment-lifecycle","finality","reconciliation","fault-recovery");
    private static final int MAX_XML=1024*1024,MAX_TESTS=10000;
    public record Counts(int tests,int failures,int errors,int skipped,String sha256){
        String line(String name){return String.join("|",name,sha256,""+tests,""+failures,""+errors,""+skipped);}
    }
    public static void context(String participant,String network,String build,SigningDomain domain){
        if(!ParticipantProtocol.isParticipantId(participant)||!participant.matches("[A-Za-z0-9_-]{1,64}")||
            !SigningDomain.validNetworkId(network)||!domain.isProduction()||network.equals(domain.networkId())||
            !build.matches("[0-9a-f]{40}|[0-9a-f]{64}"))
            throw new IllegalArgumentException("distinct test network, participant and exact build required");
    }
    private static String uuid(String s){
        if(!UUID.fromString(s).toString().equals(s))throw new IllegalArgumentException("canonical UUID required");return s;
    }
    public static void requireReadOnly(Path path)throws IOException{
        if(!Files.isDirectory(path,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(path).isReadOnly())
            throw new IOException("independently controlled read-only evidence mount required");
    }
    private static byte[] bounded(Path path)throws IOException{
        if(!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS))throw new IOException("regular report required");
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] raw=in.readNBytes(MAX_XML+1);
            if(raw.length==0||raw.length>MAX_XML)throw new IOException("report length");
            return raw;
        }
    }
    private static int count(Element element,String name)throws IOException{
        String v=element.getAttribute(name);
        if(!v.matches("0|[1-9][0-9]{0,4}"))throw new IOException("invalid report count");
        int n=Integer.parseInt(v);if(n>MAX_TESTS)throw new IOException("report count exceeds limit");return n;
    }
    public static Counts inspect(Path file,String check)throws Exception{
        if(!CHECKS.contains(check))throw new IllegalArgumentException("unknown check");
        byte[] raw=bounded(file);
        var f=DocumentBuilderFactory.newDefaultInstance();
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        f.setFeature("http://xml.org/sax/features/external-general-entities",false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities",false);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
        f.setXIncludeAware(false);f.setExpandEntityReferences(false);
        var builder=f.newDocumentBuilder();
        builder.setErrorHandler(new DefaultHandler(){
            @Override public void error(SAXParseException e)throws SAXParseException{throw e;}
            @Override public void fatalError(SAXParseException e)throws SAXParseException{throw e;}
        });
        Element root=builder.parse(new ByteArrayInputStream(raw)).getDocumentElement();
        if(!"testsuite".equals(root.getTagName())||!root.getAttribute("name").equals("ipn.integration."+check))
            throw new IOException("incorrect report suite");
        int total=0,fail=0,errors=0,skipped=0;var seen=new HashSet<List<String>>();
        for(Node n=root.getFirstChild();n!=null;n=n.getNextSibling()){
            if(!(n instanceof Element e))continue;
            if(Set.of("properties","system-out","system-err").contains(e.getTagName()))continue;
            if(!"testcase".equals(e.getTagName())||++total>MAX_TESTS)throw new IOException("unexpected report element");
            String name=e.getAttribute("name"),cls=e.getAttribute("classname");
            if(name.isBlank()||cls.isBlank()||name.length()>512||cls.length()>512||!seen.add(List.of(cls,name)))
                throw new IOException("missing or duplicate test identity");
            int states=0;
            for(Node t=e.getFirstChild();t!=null;t=t.getNextSibling()){
                if(!(t instanceof Element state))continue;
                switch(state.getTagName()){
                    case "failure" -> {fail++;states++;}
                    case "error" -> {errors++;states++;}
                    case "skipped" -> {skipped++;states++;}
                    case "system-out","system-err" -> {}
                    default -> throw new IOException("unsupported testcase state");
                }
            }
            if(states>1)throw new IOException("ambiguous testcase outcome");
        }
        if(total==0||total!=count(root,"tests")||fail!=count(root,"failures")||errors!=count(root,"errors")||
            skipped!=count(root,"skipped"))throw new IOException("report counts do not match testcase results");
        return new Counts(total,fail,errors,skipped,HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)));
    }
    /** Reconstruct the canonical manifest from original reports; counts are never accepted as free-form inputs. */
    public static String manifest(Path directory,String participant,String network,String build,String run,SigningDomain domain)throws Exception{
        context(participant,network,build,domain);uuid(run);
        var out=new StringBuilder("IPN-INTEGRATION-EVIDENCE-V1\n").append(participant).append('\n').append(network).append('\n')
            .append(build).append('\n').append(run).append('\n');
        for(String check:CHECKS)out.append(inspect(directory.resolve(check+".xml"),check).line(check)).append('\n');
        return out.toString();
    }
    public static String read(Path directory,String scope,String participant,String network,String build,OnboardingTracking.Pin pin,
            Instant now,Duration age,SigningDomain domain)throws Exception{
        requireReadOnly(directory);uuid(scope);context(participant,network,build,domain);
        var observed=EvidencePublication.verified(directory.resolve("integration.evidence"),"integration-test-evidence",pin.anchor().keyId(),
            pin.anchor().mlDsa(),pin.anchor().ecdsa(),now,age,pin.from(),pin.until(),domain);
        return describe(directory,scope,participant,network,build,observed,pin.anchor().keyId(),domain);
    }
    /** Display only after signature verification and exact original-artifact reconstruction. */
    public static String describe(Path directory,String scope,String participant,String network,String build,EvidencePublication.Verified observed,
            String issuer,SigningDomain domain)throws Exception{
        uuid(scope);context(participant,network,build,domain);
        if(!issuer.matches("[A-Za-z0-9._-]{1,64}"))throw new IllegalArgumentException("issuer identifier");
        byte[] raw=observed.payload();for(byte b:raw)if(b<0||b==0)throw new IOException("non-ASCII manifest");
        String value=new String(raw,StandardCharsets.US_ASCII);String[] lines=value.split("\n",-1);
        if(lines.length!=6+CHECKS.size()||!value.equals(manifest(directory,participant,network,build,lines[4],domain)))
            throw new GeneralSecurityException("signed manifest does not match original reports or configured scope");
        var rows=new StringJoiner(",","[","]");
        for(int i=0;i<CHECKS.size();i++){
            String[] p=lines[5+i].split("\\|",-1);
            rows.add("{\"check\":\""+p[0]+"\",\"sha256\":\""+p[1]+"\",\"tests\":"+p[2]+",\"failures\":"+p[3]+
                ",\"errors\":"+p[4]+",\"skipped\":"+p[5]+"}");
        }
        return "{\"schema\":\"ipn-integration-evidence-v1\",\"scope\":\""+scope+"\",\"participant\":\""+participant+
            "\",\"testNetwork\":\""+network+"\",\"build\":\""+build+"\",\"run\":\""+lines[4]+"\",\"issuer\":\""+issuer+
            "\",\"publishedAt\":\""+observed.observed()+"\",\"checks\":"+rows+"}";
    }
}
