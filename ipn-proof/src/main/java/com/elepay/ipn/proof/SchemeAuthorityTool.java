package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;

/**
 * Scheme authority tooling, for the key custodian, not for IPN operators. Run it on a machine IPN administrators
 * cannot reach. Development key files only; a live scheme authority keeps its keys in an HSM.
 *
 *   keygen DIR                       new authority key pair: authority-pq.pk8, authority-ec.pk8 (owner-only), *.spki (public)
 *   attest DIR AUTHORITY_KEY_ID PARTICIPANT KEY_ID ML_DSA.spki EC.spki DAYS
 *                                    prints the attestation for public keys the participant delivered out of band
 */
public final class SchemeAuthorityTool {
    private SchemeAuthorityTool() {}

    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(args.length==2&&args[0].equals("keygen")){
            Path dir=Path.of(args[1]);Files.createDirectories(dir);
            KeyPair pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));KeyPair ec=g.generateKeyPair();
            writeSecret(dir.resolve("authority-pq.pk8"),pq.getPrivate().getEncoded());writeSecret(dir.resolve("authority-ec.pk8"),ec.getPrivate().getEncoded());
            Files.write(dir.resolve("authority-pq.spki"),pq.getPublic().getEncoded());Files.write(dir.resolve("authority-ec.spki"),ec.getPublic().getEncoded());
            System.out.println("Scheme authority keys written to "+dir+". Distribute only the .spki files to banks.");
        }else if((args.length==8||args.length==9)&&args[0].equals("attest")){
            Path dir=Path.of(args[1]);
            KeyAttestation.Role role=args.length==9?KeyAttestation.Role.valueOf(args[8]):KeyAttestation.inferRole(args[3]);
            var attestation=KeyAttestation.issue(role,args[3],args[4],publicKey(Path.of(args[5]),"ML-DSA-65"),publicKey(Path.of(args[6]),"EC"),
                Instant.now(),Instant.now().plus(Duration.ofDays(Long.parseLong(args[7]))),args[2],
                ResponseSigningBackend.developmentFile(dir.resolve("authority-pq.pk8"),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(dir.resolve("authority-ec.pk8"),"EC"));
            System.out.println(attestation.encode());
        }else{
            System.err.println("Usage: keygen DIR | attest DIR AUTHORITY_KEY_ID PARTICIPANT KEY_ID ML_DSA.spki EC.spki DAYS [PARTICIPANT|SETTLEMENT_AGENT|IDENTITY_PROVIDER|WITNESS]");
            System.exit(2);
        }
    }
    public static PublicKey publicKey(Path spki,String algorithm)throws Exception{
        return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(Files.readAllBytes(spki)));
    }
    private static void writeSecret(Path file,byte[] bytes)throws Exception{
        Files.write(file,bytes);Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));
    }
}
