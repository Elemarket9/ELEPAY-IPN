package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.*;

/** Immutable request for a domestic-currency claim; not a funded claim or a balance. Reference is an opaque platform UUID. */
public record ClaimIntent(UUID id,String platform,UUID platformReference,String sponsor,ClaimIdentity.Tag subject,
                          BigDecimal amount,Purpose purpose,Instant expiresAt){
    public enum Purpose { REMITTANCE,CREATOR_EARNINGS,FREELANCER_EARNINGS,SALARY,MERCHANT_SETTLEMENT,GOVERNMENT_DISBURSEMENT,OTHER_APPROVED_PAYOUT }
    public ClaimIntent{
        Objects.requireNonNull(id);Objects.requireNonNull(platformReference);Objects.requireNonNull(subject);
        Objects.requireNonNull(purpose);Objects.requireNonNull(expiresAt);
        ParticipantProtocol.validateActor(platform);ParticipantProtocol.validateActor(sponsor);
        amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
        // PostgreSQL timestamps retain microseconds. Never sign terms that silently round on storage.
        if(expiresAt.getNano()%1000!=0)throw new IllegalArgumentException("expiry precision");
    }
    public byte[] statement(SigningDomain domain){
        return String.join("\n",domain.statement("CLAIM-INTENT"),id.toString(),platform,platformReference.toString(),sponsor,
            Integer.toString(subject.version()),subject.digest(),amount.toPlainString(),Settings.settlementCurrency(),purpose.name(),expiresAt.toString()).getBytes(StandardCharsets.US_ASCII);
    }
    public String digest(SigningDomain domain)throws GeneralSecurityException{
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(statement(domain)));
    }
}
