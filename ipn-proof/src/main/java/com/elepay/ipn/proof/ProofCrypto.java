package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ProtocolLimits;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;

/** Shared EC P-256 curve and hybrid signature length checks for offline proof verifiers. */
final class ProofCrypto {
    private static final ECParameterSpec P256 = initP256();

    private ProofCrypto() {}

    private static ECParameterSpec initP256() {
        try {
            var params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    static boolean isP256(PublicKey key) {
        if (!(key instanceof ECPublicKey ec)) return false;
        ECParameterSpec p = ec.getParams();
        return p != null
            && p.getCurve().equals(P256.getCurve())
            && p.getGenerator().equals(P256.getGenerator())
            && p.getOrder().equals(P256.getOrder())
            && p.getCofactor() == P256.getCofactor();
    }

    static boolean validSignatureLengths(byte[] pqSignature, byte[] ecSignature) {
        return pqSignature != null
            && pqSignature.length == ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES
            && ecSignature != null
            && ecSignature.length >= ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES
            && ecSignature.length <= ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES;
    }
}
