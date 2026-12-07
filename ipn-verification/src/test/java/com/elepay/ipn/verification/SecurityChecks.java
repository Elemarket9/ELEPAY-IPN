package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.HardenedXml;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.SecretFiles;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.xml.sax.SAXException;
import org.w3c.dom.ls.LSException;

/** Synthetic schema and disposable keys only; no production credentials or wire certification. */
public final class SecurityChecks {
    private SecurityChecks() {}
    public static void main(String[] args) throws Exception {
        crypto();
        networkDomains();
        xml();
        secretFiles();
        System.out.println("PASS: Java hybrid signature and hardened XML checks");
    }

    private static void networkDomains()throws Exception{
        var dev=com.elepay.ipn.kernel.SigningDomain.development();
        var prod=com.elepay.ipn.kernel.SigningDomain.production("test-national");
        var other=com.elepay.ipn.kernel.SigningDomain.production("test-other");
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));var ec=generator.generateKeyPair();
        var keys=new HybridVerifier.Keys("BANK-A","k1",pq.getPublic(),ec.getPublic(),now.minusSeconds(60),now.plusSeconds(60),false);
        var msg=new HybridVerifier.Message("BANK-A","k1","pacs.008",UUID.randomUUID(),now,bytes("payment"));
        for(var domain:new com.elepay.ipn.kernel.SigningDomain[]{dev,prod,other}){
            byte[] input=HybridVerifier.signingInput(msg,domain);
            byte[] ps=signBytes("ML-DSA-65",pq,input),es=signBytes("SHA256withECDSA",ec,input);
            for(var expected:new com.elepay.ipn.kernel.SigningDomain[]{dev,prod,other})
                check(new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),expected).verify("BANK-A",keys,msg,ps,es)==domain.equals(expected),"ingress domain separation");
            byte[] response=com.elepay.ipn.kernel.NativeResponseSigner.input("BANK-A",msg.requestId(),"pacs.008",200,"k1",now,bytes("ok"),domain);
            var proof=new com.elepay.ipn.kernel.NativeResponseSigner.Proof("k1",now,signBytes("ML-DSA-65",pq,response),signBytes("SHA256withECDSA",ec,response));
            for(var expected:new com.elepay.ipn.kernel.SigningDomain[]{dev,prod,other})
                check(com.elepay.ipn.kernel.NativeResponseSigner.verifyBound("BANK-A","k1",pq.getPublic(),ec.getPublic(),now.minusSeconds(60),now.plusSeconds(60),false,now,msg,200,bytes("ok"),proof,expected)==domain.equals(expected),"response domain separation");
            var amount=new java.math.BigDecimal("1.0000");byte[] previous=new byte[32];
            String hash=java.util.HexFormat.of().formatHex(com.elepay.ipn.kernel.JournalDigest.hash(0,previous,1,msg.requestId(),"BANK-A","BANK-B",amount));
            byte[] evidence=bytes(String.join("\n",domain.finality(1),"k1",msg.requestId().toString(),"BANK-A","BANK-B","1.0000","GHS","SETTLED_FINAL","1","0".repeat(64),hash,"a".repeat(64),now.toString()));
            for(var expected:new com.elepay.ipn.kernel.SigningDomain[]{dev,prod,other}){
                boolean accepted;
                try{com.elepay.ipn.finality.CoreFinality.parse(evidence,expected);accepted=true;}catch(IllegalArgumentException invalid){accepted=false;}
                check(accepted==domain.equals(expected),"finality domain separation");
            }
        }
        System.out.println("PASS: development and two production networks cannot share ingress, response or finality signing domains");
    }
    private static byte[] signBytes(String algorithm,KeyPair key,byte[] input)throws Exception{
        var signature=Signature.getInstance(algorithm);signature.initSign(key.getPrivate());signature.update(input);return signature.sign();
    }

    private static void secretFiles()throws Exception{
        var dir=java.nio.file.Files.createTempDirectory("ipn-secret-test");
        var file=dir.resolve("pin");var link=dir.resolve("link");
        try{
            java.nio.file.Files.writeString(file,"test-pin");
            java.nio.file.Files.setPosixFilePermissions(file,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            char[] chars=SecretFiles.readChars(file);
            check(java.util.Arrays.equals(chars,new char[]{'t','e','s','t','-','p','i','n'}),"private mounted credential");
            java.util.Arrays.fill(chars,'\0');
            java.nio.file.Files.createSymbolicLink(link,file);
            try{SecretFiles.readChars(link);throw new AssertionError("symlink accepted");}catch(java.io.IOException expected){/* denied */}
            java.nio.file.Files.setPosixFilePermissions(file,java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            try{SecretFiles.readChars(file);throw new AssertionError("world-readable credential accepted");}catch(java.io.IOException expected){/* denied */}
            java.nio.file.Files.setPosixFilePermissions(file,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            java.nio.file.Files.writeString(file,"bad\n");
            try{SecretFiles.readChars(file);throw new AssertionError("multiline credential accepted");}catch(java.io.IOException expected){/* denied */}
        }finally{java.nio.file.Files.deleteIfExists(link);java.nio.file.Files.deleteIfExists(file);java.nio.file.Files.deleteIfExists(dir);}
        System.out.println("PASS: mounted secret file permissions, symlink and malformed value rejection");
    }
    private static void crypto() throws Exception {
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        var verifier=new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC));
        KeyPair pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var ecGenerator=KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ec=ecGenerator.generateKeyPair();
        var keys=new HybridVerifier.Keys("BANK-A","k1",pq.getPublic(),ec.getPublic(),
                now.minusSeconds(60),now.plusSeconds(60),false);
        UUID id=UUID.randomUUID();
        var msg=new HybridVerifier.Message("BANK-A","k1","pacs.008",id,now,bytes("payment"));
        byte[] p=sign("ML-DSA-65",pq,msg), e=sign("SHA256withECDSA",ec,msg);
        check(verifier.verify("BANK-A",keys,msg,p,e),"both signatures required and valid");
        check(!verifier.verify("BANK-B",keys,msg,p,e),"wrong authenticated tenant");
        check(!verifier.verify("BANK-A",keys,msg,p,null),"missing classical");
        check(!verifier.verify("BANK-A",keys,msg,null,e),"missing PQ");
        byte[] bad=p.clone(); bad[100]^=1;
        check(!verifier.verify("BANK-A",keys,msg,bad,e),"tampered PQ");
        byte[] badEc=e.clone(); badEc[badEc.length-1]^=1;
        check(!verifier.verify("BANK-A",keys,msg,p,badEc),"tampered ECDSA");
        for(var changed: new HybridVerifier.Message[]{
                new HybridVerifier.Message("BANK-A","k1","pacs.008",id,now,bytes("different")),
                new HybridVerifier.Message("BANK-A","k1","pacs.002",id,now,bytes("payment")),
                new HybridVerifier.Message("BANK-A","k1","pacs.008",UUID.randomUUID(),now,bytes("payment")),
                new HybridVerifier.Message("BANK-A","k2","pacs.008",id,now,bytes("payment"))}) {
            check(!verifier.verify("BANK-A",keys,changed,p,e),"signed context must be bound");
        }
        var stale=new HybridVerifier.Message("BANK-A","k1","pacs.008",id,now.minusSeconds(31),bytes("payment"));
        check(!verifier.verify("BANK-A",keys,stale,sign("ML-DSA-65",pq,stale),sign("SHA256withECDSA",ec,stale)),"stale signature");
        var revoked=new HybridVerifier.Keys("BANK-A","k1",pq.getPublic(),ec.getPublic(),
                now.minusSeconds(60),now.plusSeconds(60),true);
        check(!verifier.verify("BANK-A",revoked,msg,p,e),"revoked key");
        var expired=new HybridVerifier.Keys("BANK-A","k1",pq.getPublic(),ec.getPublic(),
                now.minusSeconds(60),now,false);
        check(!verifier.verify("BANK-A",expired,msg,p,e),"expired key");
        ecGenerator.initialize(new ECGenParameterSpec("secp384r1"));
        var wrongCurve=ecGenerator.generateKeyPair();
        var wrongKeys=new HybridVerifier.Keys("BANK-A","k1",pq.getPublic(),wrongCurve.getPublic(),
                now.minusSeconds(60),now.plusSeconds(60),false);
        check(!verifier.verify("BANK-A",wrongKeys,msg,p,e),"wrong EC curve");
        var wrongPq=KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
        var wrongPqKeys=new HybridVerifier.Keys("BANK-A","k1",wrongPq.getPublic(),ec.getPublic(),
                now.minusSeconds(60),now.plusSeconds(60),false);
        check(!verifier.verify("BANK-A",wrongPqKeys,msg,p,e),"wrong PQ parameter set");
        System.out.println("PASS: dual signatures, tenant and context binding, freshness, key validity, downgrade rejection");
    }

    private static byte[] sign(String alg,KeyPair key,HybridVerifier.Message m) throws Exception {
        Signature s=Signature.getInstance(alg);
        s.initSign(key.getPrivate());
        s.update(HybridVerifier.signingInput(m));
        return s.sign();
    }

    private static void xml() throws Exception {
        var validator=new HardenedXml(bytes("""
            <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
              <xs:element name="payment" type="xs:positiveInteger"/>
            </xs:schema>
            """));
        check(validator.validate(bytes("<payment>3</payment>")).getDocumentElement().getTagName().equals("payment"),"valid XML");
        for(String bad: new String[]{
                "<payment>0</payment>",
                "<unknown>3</unknown>",
                "<payment>3</payment><payment>4</payment>",
                "<!DOCTYPE payment [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><payment>&x;</payment>",
                "<!DOCTYPE payment [<!ENTITY x '3'>]><payment>&x;</payment>",
                "<!DOCTYPE payment SYSTEM 'https://invalid.example/test.dtd'><payment>3</payment>",
                "<payment xmlns:xi='http://www.w3.org/2001/XInclude'><xi:include href='file:///etc/passwd'/></payment>",
                "<payment>"+ "<x>".repeat(80)+"3"+"</x>".repeat(80)+"</payment>",
                "<payment>"+"3".repeat(65536)+"</payment>"}) {
            try { validator.validate(bytes(bad)); throw new AssertionError("invalid XML accepted"); }
            catch(SAXException expected) { /* rejected */ }
        }
        try {
            new HardenedXml(bytes("""
                <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
                  <xs:include schemaLocation="https://invalid.example/test.xsd"/>
                </xs:schema>
                """));
            throw new AssertionError("external schema accepted");
        } catch(SAXException | LSException expected) { /* rejected */ }
        System.out.println("PASS: strict XSD, DTD/XXE, XInclude, external schema and size rejection");
    }

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static void check(boolean value,String label) { if(!value) throw new AssertionError(label); }
}
