package com.elepay.ipn.proof;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.io.IOException;
import java.util.Objects;

/** The scheme authority's public keys, pinned by each bank. The only trust root of the bank-side verifier. */
public record TrustAnchor(String keyId,PublicKey mlDsa,PublicKey ecdsa) {
    public TrustAnchor{
        Objects.requireNonNull(keyId);Objects.requireNonNull(mlDsa);Objects.requireNonNull(ecdsa);
        if(!"ML-DSA-65".equals(mlDsa.getAlgorithm())&&!"ML-DSA".equals(mlDsa.getAlgorithm()))throw new IllegalArgumentException("anchor ML-DSA key");
        if(!"EC".equals(ecdsa.getAlgorithm())||!ProofCrypto.isP256(ecdsa))throw new IllegalArgumentException("anchor EC key");
    }
    /** Loads X.509 SubjectPublicKeyInfo files distributed by the scheme authority. */
    public static TrustAnchor load(String keyId,Path mlDsaSpki,Path ecdsaSpki)throws IOException,GeneralSecurityException{
        return new TrustAnchor(keyId,
            KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(mlDsaSpki))),
            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(ecdsaSpki))));
    }
}
