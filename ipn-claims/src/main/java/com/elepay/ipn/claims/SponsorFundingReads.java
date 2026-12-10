package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import javax.sql.DataSource;
import java.sql.*;
import java.math.BigDecimal;
import java.time.*;
import java.util.*;

/** Exact sponsor-scoped read. Never grants reservation or returns identity evidence. */
public final class SponsorFundingReads {
    private final DataSource db;
    private final SigningDomain domain;
    public SponsorFundingReads(DataSource db,SigningDomain domain){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);
    }
    public record Status(UUID claim,String platform,UUID platformReference,BigDecimal amount,ClaimIntent.Purpose purpose,
        Instant expiresAt,String intentDigest,UUID request,boolean requestRecorded,Instant requestVerifiedAt,
        UUID effectiveRequest,Instant effectiveSignedAt,Instant reservedAt,String state){
        public Status{
            Objects.requireNonNull(claim);Objects.requireNonNull(platformReference);Objects.requireNonNull(request);
            ParticipantProtocol.validateActor(platform);Objects.requireNonNull(purpose);Objects.requireNonNull(expiresAt);
            amount=Money.parse(amount.toPlainString());
            if(!intentDigest.matches("[0-9a-f]{64}")||requestRecorded!=(requestVerifiedAt!=null)||
                (effectiveRequest==null)!=(effectiveSignedAt==null)||!Set.of("LOCAL_RELEASE_RECORDED","LOCAL_NONCREDIT_UNDER_REVIEW",
                "LOCAL_DISPATCH_RECORDED","INTERBANK_CONVERSION_RECORDED","EXPIRED_RELEASED","EXPIRY_PENDING_RELEASE","RESERVED",
                "INTENT_EXPIRED","AWAITING_FX_EXECUTION","PENDING_FUNDING","AUTHORIZATION_STALE","AUTHORIZED_NOT_RESERVED").contains(state))
                throw new IllegalArgumentException("invalid sponsor observation");
        }
        public String json(){
            return "{\"claimId\":\""+claim+"\",\"platform\":\""+platform+"\",\"platformReference\":\""+platformReference+
                "\",\"amount\":\""+amount.toPlainString()+"\",\"currency\":\""+Settings.settlementCurrency()+"\",\"purpose\":\""+purpose+
                "\",\"expiresAt\":\""+expiresAt+"\",\"intentDigest\":\""+intentDigest+"\",\"requestId\":\""+request+
                "\",\"requestRecorded\":"+requestRecorded+",\"requestVerifiedAt\":"+nullable(requestVerifiedAt)+
                ",\"effectiveRequestId\":"+nullable(effectiveRequest)+",\"effectiveSignedAt\":"+nullable(effectiveSignedAt)+
                ",\"reservedAt\":"+nullable(reservedAt)+",\"state\":\""+state+"\"}";
        }
        private static String nullable(Object value){return value==null?"null":"\""+value+"\"";}
    }
    public Optional<Status> status(String sponsor,String fingerprint,UUID claim,UUID request)throws SQLException{
        ParticipantProtocol.validateActor(sponsor);Objects.requireNonNull(claim);Objects.requireNonNull(request);
        if(!fingerprint.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("certificate pin");
        try(var c=db.getConnection()){
            c.setReadOnly(true);domain.requireDatabase(c);
            try(var p=c.prepareStatement("SELECT * FROM public.claim_sponsor_funding_status(?,?,?,?)")){
                p.setString(1,sponsor);p.setString(2,fingerprint);p.setObject(3,claim);p.setObject(4,request);
                p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){
                    if(!r.next())return Optional.empty();
                    var actual=r.getObject("claim_id",UUID.class);
                    if(!claim.equals(actual))throw new SQLException("sponsor claim correlation mismatch");
                    var result=new Status(actual,r.getString("platform"),r.getObject("platform_reference",UUID.class),
                        r.getBigDecimal("amount"),ClaimIntent.Purpose.valueOf(r.getString("purpose")),instant(r,"expires_at"),
                        r.getString("intent_digest"),request,r.getBoolean("request_recorded"),instant(r,"request_verified_at"),
                        r.getObject("effective_request",UUID.class),instant(r,"effective_signed_at"),instant(r,"reserved_at"),r.getString("state"));
                    if(r.next())throw new SQLException("ambiguous sponsor observation");
                    return Optional.of(result);
                }
            }
        }
    }
    private static Instant instant(ResultSet r,String field)throws SQLException{
        var value=r.getObject(field,OffsetDateTime.class);return value==null?null:value.toInstant();
    }
}
