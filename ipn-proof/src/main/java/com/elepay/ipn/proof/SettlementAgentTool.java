package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.SigningDomain;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.UUID;

/**
 * Settlement agent tooling, run by the holder of the scheme's settlement account, never by IPN operators.
 * Development key files only; a live settlement agent signs from an HSM.
 *
 *   keygen DIR                                  agent-pq.pk8, agent-ec.pk8 (owner-only), agent-pq.spki, agent-ec.spki
 *   fund DIR KEY_ID ATTESTATION_FILE PARTICIPANT FUND|DEFUND AMOUNT
 *                                               prints one signed funding instruction; the IPN owner applies it with
 *                                               SELECT ipn_apply_funding('<line>')
 */
public final class SettlementAgentTool {
    private SettlementAgentTool() {}

    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(args.length==2&&args[0].equals("keygen")){
            Path dir=Path.of(args[1]);Files.createDirectories(dir);
            KeyPair pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));KeyPair ec=g.generateKeyPair();
            secret(dir.resolve("agent-pq.pk8"),pq.getPrivate().getEncoded());secret(dir.resolve("agent-ec.pk8"),ec.getPrivate().getEncoded());
            Files.write(dir.resolve("agent-pq.spki"),pq.getPublic().getEncoded());Files.write(dir.resolve("agent-ec.spki"),ec.getPublic().getEncoded());
            System.out.println("Settlement agent keys written to "+dir+". Have the scheme authority attest the .spki files to "+FundingInstruction.AGENT+".");
        }else if(args.length==7&&args[0].equals("fund")){
            Path dir=Path.of(args[1]);
            PublicKey pqPub=SchemeAuthorityTool.publicKey(dir.resolve("agent-pq.spki"),"ML-DSA-65");
            PublicKey ecPub=SchemeAuthorityTool.publicKey(dir.resolve("agent-ec.spki"),"EC");
            String attestation=Files.readString(Path.of(args[3])).strip();
            validateAttestation(attestation,args[2],pqPub,ecPub);
            var instruction=FundingInstruction.issue(UUID.randomUUID(),args[4],args[5],new BigDecimal(args[6]),args[2],
                pqPub,ecPub,attestation,
                ResponseSigningBackend.developmentFile(dir.resolve("agent-pq.pk8"),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(dir.resolve("agent-ec.pk8"),"EC"));
            System.out.println(instruction.encode());
        }else if(args.length==7&&args[0].equals("statement")){
            // V069: the settlement account's balance at the RTGS at one moment (ISO 8601 instant), for the witness.
            Path dir=Path.of(args[1]);
            PublicKey pqPub=SchemeAuthorityTool.publicKey(dir.resolve("agent-pq.spki"),"ML-DSA-65");
            PublicKey ecPub=SchemeAuthorityTool.publicKey(dir.resolve("agent-ec.spki"),"EC");
            String attestation=Files.readString(Path.of(args[3])).strip();
            validateAttestation(attestation,args[2],pqPub,ecPub);
            var statement=SettlementStatement.issue(UUID.randomUUID(),args[4],new BigDecimal(args[5]),Instant.parse(args[6]),args[2],
                pqPub,ecPub,attestation,
                ResponseSigningBackend.developmentFile(dir.resolve("agent-pq.pk8"),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(dir.resolve("agent-ec.pk8"),"EC"));
            System.out.println(statement.encode());
        }else{
            System.err.println("Usage: keygen DIR | fund DIR KEY_ID ATTESTATION_FILE PARTICIPANT FUND|DEFUND AMOUNT | statement DIR KEY_ID ATTESTATION_FILE ACCOUNT BALANCE AS_OF");
            System.exit(2);
        }
    }
    private static void validateAttestation(String attestation,String keyId,PublicKey pqPub,PublicKey ecPub)throws Exception{
        KeyAttestation att=KeyAttestation.decode(attestation,SigningDomain.current());
        if(!att.covers(KeyAttestation.Role.SETTLEMENT_AGENT,FundingInstruction.AGENT,keyId,pqPub,ecPub,Instant.now()))
            throw new IllegalArgumentException("attestation does not cover this settlement agent key");
    }
    private static void secret(Path file,byte[] bytes)throws Exception{
        Files.write(file,bytes);Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));
    }
}
