package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Properties;
import java.util.UUID;

/**
 * Production settlement-agent CLI backed by a hardware token (never file keys).
 *
 *   fund CONFIG PARTICIPANT FUND|DEFUND AMOUNT
 *   statement CONFIG ACCOUNT BALANCE [AS_OF_ISO8601]
 *
 * CONFIG is a private properties file containing:
 *   agent.key.id, agent.pq.spki, agent.ec.spki, agent.attestation.file,
 *   anchor.key.id, anchor.pq.spki, anchor.ec.spki,
 *   signer.provider, signer.keystore.type, signer.pin.file, signer.pq.alias, signer.ec.alias
 */
public final class ProductionSettlementAgent {
    private ProductionSettlementAgent() {}

    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        if(args.length<2)usage();
        var domain=SigningDomain.current();
        var props=properties(Path.of(args[1]));
        var anchor=TrustAnchor.load(req(props,"anchor.key.id"),Path.of(req(props,"anchor.pq.spki")),Path.of(req(props,"anchor.ec.spki")));
        var agentPq=SchemeAuthorityTool.publicKey(Path.of(req(props,"agent.pq.spki")),"ML-DSA-65");
        var agentEc=SchemeAuthorityTool.publicKey(Path.of(req(props,"agent.ec.spki")),"EC");
        String agentKeyId=req(props,"agent.key.id");
        String attestation=readText(Path.of(req(props,"agent.attestation.file")),com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS).strip();
        var signer=hardwareSigner(props);

        switch(args[0]){
            case "fund" -> {
                if(args.length!=5)usage();
                var fi=FundingInstruction.issue(UUID.randomUUID(),args[2],args[3],Money.parse(args[4]),agentKeyId,
                    agentPq,agentEc,attestation,signer,domain);
                String err=fi.verify(anchor,domain);
                if(err!=null)throw new GeneralSecurityException("funding instruction failed self-verification: "+err);
                System.out.println(fi.encode(domain));
            }
            case "statement" -> {
                if(args.length!=4&&args.length!=5)usage();
                Instant asOf=args.length==5?Instant.parse(args[4]):Instant.now();
                var stmt=SettlementStatement.issue(UUID.randomUUID(),args[2],Money.parseNonNegative(args[3]),asOf,agentKeyId,
                    agentPq,agentEc,attestation,signer,domain);
                String err=stmt.verify(anchor,domain);
                if(err!=null)throw new GeneralSecurityException("settlement statement failed self-verification: "+err);
                System.out.println(stmt.encode(domain));
            }
            default -> usage();
        }
    }

    private static void usage(){
        throw new IllegalArgumentException("Usage: settlement-agent-production fund CONFIG PARTICIPANT FUND|DEFUND AMOUNT | statement CONFIG ACCOUNT BALANCE [AS_OF]");
    }
    private static Properties properties(Path path)throws IOException{
        SecretFiles.requirePrivate(path);
        var p=new Properties();
        p.load(new StringReader(readText(path,16384)));
        return p;
    }
    private static String req(Properties p,String key){
        String v=p.getProperty(key);
        if(v==null||v.isBlank())throw new IllegalArgumentException("missing config property "+key);
        return v.strip();
    }
    private static ResponseSigningBackend hardwareSigner(Properties p)throws Exception{
        var signer=ResponseSigningBackend.provider(req(p,"signer.provider"),req(p,"signer.keystore.type"),
            SecretFiles.readChars(Path.of(req(p,"signer.pin.file"))),req(p,"signer.pq.alias"),req(p,"signer.ec.alias"));
        if(!signer.tokenBacked())throw new GeneralSecurityException("hardware signer required");
        return signer;
    }
    private static String readText(Path path,int max)throws IOException{
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(max+1);
            if(bytes.length>max)throw new IOException("oversized file "+path.getFileName());
            return new String(bytes,StandardCharsets.US_ASCII);
        }
    }
}
