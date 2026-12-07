package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;

/** Bank-issued opaque random token, resolved only by the bank. Not a Ghana Card number or ordinary account ID. */
public final class ClaimAccount {
    private ClaimAccount(){}
    public static String newToken(){return "C-"+UUID.randomUUID().toString().replace("-","");}
    public static String digest(SigningDomain domain,String receiver,String canonicalAccount)throws GeneralSecurityException{
        ParticipantProtocol.validateActor(receiver);
        if(canonicalAccount==null||!canonicalAccount.matches("LOCAL:C-[0-9a-f]{32}"))
            throw new IllegalArgumentException("claim account token");
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
            String.join("\n",domain.statement("CLAIM-ACCOUNT"),receiver,canonicalAccount).getBytes(StandardCharsets.US_ASCII)));
    }
}
