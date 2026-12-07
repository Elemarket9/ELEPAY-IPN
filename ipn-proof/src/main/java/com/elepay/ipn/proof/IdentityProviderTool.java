package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Development stand-in for an identity verification provider's adapter (the IVSP side, never the bank or IPN).
 * A live provider runs the NIA biometric match and signs from an HSM; this tool only signs.
 *
 *   keygen DIR                       ivsp-pq.pk8, ivsp-ec.pk8, subject.key (owner-only), ivsp-pq.spki, ivsp-ec.spki
 *   verify DIR PROVIDER KEY_ID ATTESTATION_FILE BANK DOCUMENT CHALLENGE CARD_ID
 *                                    prints one signed MATCH for that payment challenge. The card ID never leaves
 *                                    the provider: the output carries only a per-bank pseudonym of it.
 */
public final class IdentityProviderTool {
    private IdentityProviderTool(){}

    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(args.length==2&&args[0].equals("keygen")){
            Path dir=Path.of(args[1]);Files.createDirectories(dir);
            KeyPair pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));KeyPair ec=g.generateKeyPair();
            byte[] subjectKey=new byte[32];new SecureRandom().nextBytes(subjectKey);
            secret(dir.resolve("ivsp-pq.pk8"),pq.getPrivate().getEncoded());secret(dir.resolve("ivsp-ec.pk8"),ec.getPrivate().getEncoded());
            secret(dir.resolve("subject.key"),subjectKey);
            Files.write(dir.resolve("ivsp-pq.spki"),pq.getPublic().getEncoded());Files.write(dir.resolve("ivsp-ec.spki"),ec.getPublic().getEncoded());
            System.out.println("Provider keys written to "+dir+". Have the scheme authority attest the .spki files to the provider's IVSP-... identity.");
        }else if(args.length==9&&args[0].equals("verify")){
            Path dir=Path.of(args[1]);
            var v=IdentityVerification.issue(UUID.randomUUID(),args[2],args[5],args[6],Instant.now(),args[7],
                subject(Files.readAllBytes(dir.resolve("subject.key")),args[5],args[8]),args[3],
                SchemeAuthorityTool.publicKey(dir.resolve("ivsp-pq.spki"),"ML-DSA-65"),SchemeAuthorityTool.publicKey(dir.resolve("ivsp-ec.spki"),"EC"),
                Files.readString(Path.of(args[4])).strip(),
                ResponseSigningBackend.developmentFile(dir.resolve("ivsp-pq.pk8"),"ML-DSA-65"),ResponseSigningBackend.developmentFile(dir.resolve("ivsp-ec.pk8"),"EC"));
            System.out.println(v.encode());
        }else{
            System.err.println("Usage: keygen DIR | verify DIR PROVIDER KEY_ID ATTESTATION_FILE BANK DOCUMENT CHALLENGE CARD_ID");
            System.exit(2);
        }
    }

    /** Per-bank pseudonym of a card holder: HMAC-SHA256(provider secret, bank, card ID). */
    public static String subject(byte[] providerSecret,String bank,String cardId)throws Exception{
        var mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(providerSecret,"HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal((bank+"\n"+cardId).getBytes(StandardCharsets.UTF_8)));
    }
    private static void secret(Path file,byte[] bytes)throws Exception{
        Files.write(file,bytes);Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));
    }
}
