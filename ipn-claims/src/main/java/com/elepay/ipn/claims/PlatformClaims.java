package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Platform-specific intake and status only. The certificate comes from the verified TLS peer, never a header. */
public final class PlatformClaims{
    private final DataSource db;private final SigningDomain domain;private final ClaimIdentity identity;private final boolean monitoring;
    public record Instruction(UUID claim,UUID reference,String ghanaCard,BigDecimal netGhs,ClaimIntent.Purpose purpose,Instant expires,UUID quote){
        public Instruction{
            Objects.requireNonNull(claim);Objects.requireNonNull(reference);Objects.requireNonNull(purpose);Objects.requireNonNull(expires);
            ghanaCard=ClaimIdentity.normalize(ghanaCard);netGhs=Money.parse(Objects.requireNonNull(netGhs).toPlainString());
        }
        @Override public String toString(){return "Instruction[redacted]";}
    }
    public record Status(UUID claim,BigDecimal amount,Instant expires,String state){}
    public static final int MAX_BATCH_ITEMS=Settings.getInt(Settings.Key.CLAIM_PLATFORM_MAX_BATCH_ITEMS);
    public record BatchItem(int ordinal,UUID reference,Status status){}
    public record Batch(UUID batch,List<BatchItem> items){
        public Batch{Objects.requireNonNull(batch);items=List.copyOf(items);}
    }
    private record Scope(String platform,String sponsor,boolean domestic,boolean foreign){}
    public PlatformClaims(DataSource db,SigningDomain domain,ClaimIdentity identity){

        this(db,domain,Objects.requireNonNull(identity),false);
    }
    private PlatformClaims(DataSource db,SigningDomain domain,ClaimIdentity identity,boolean monitoring){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.identity=identity;this.monitoring=monitoring;
    }
    public static PlatformClaims monitoring(DataSource db,SigningDomain domain){
        return new PlatformClaims(db,domain,null,true);
    }
    private void requireIntake()throws GeneralSecurityException{
        if(monitoring)throw new GeneralSecurityException("monitoring credential cannot submit instructions");
    }
    public void check(String certificate)throws Exception{transaction(c->{scope(c,certificate);return null;});}
    public Status submit(String certificate,Instruction r)throws Exception{
        requireIntake();
        return transaction(c->{
            var s=scope(c,certificate);
            if(r.quote()==null?!s.domestic():!s.foreign())throw new GeneralSecurityException("payout type unavailable");
            var intent=new ClaimIntent(r.claim(),s.platform(),r.reference(),s.sponsor(),identity.tag(r.ghanaCard()),r.netGhs(),r.purpose(),r.expires());
            try(var p=c.prepareStatement(r.quote()==null?"SELECT public.claim_intake_submit(?,?,?,?,?,?,?,?,?,?)":"SELECT public.claim_fx_bind(?,?,?,?,?,?,?,?,?,?,?)")){
                int i=1;if(r.quote()!=null)p.setObject(i++,r.quote());
                p.setObject(i++,intent.id());p.setString(i++,intent.platform());p.setObject(i++,intent.platformReference());p.setString(i++,intent.sponsor());
                p.setInt(i++,intent.subject().version());p.setString(i++,intent.subject().digest());p.setBigDecimal(i++,intent.amount());
                p.setString(i++,intent.purpose().name());p.setObject(i++,intent.expiresAt().atOffset(ZoneOffset.UTC));p.setString(i,intent.digest(domain));
                p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var row=p.executeQuery()){if(!row.next()||!intent.id().equals(row.getObject(1,UUID.class)))throw new SQLException("claim intake mismatch");}
            }
            return read(c,certificate,r.reference()).orElseThrow(()->new SQLException("committed claim unavailable"));
        });
    }
    public Optional<Status> status(String certificate,UUID reference)throws Exception{
        Objects.requireNonNull(reference);return transaction(c->{scope(c,certificate);return read(c,certificate,reference);});
    }
    public Batch submitBatch(String certificate,UUID batch,List<Instruction> instructions)throws Exception{
        requireIntake();
        Objects.requireNonNull(batch);var items=List.copyOf(instructions);
        if(items.isEmpty()||items.size()>MAX_BATCH_ITEMS)throw new IllegalArgumentException("batch size");
        return transaction(c->{
            var s=scope(c,certificate);var refs=new HashSet<UUID>();var claims=new HashSet<UUID>();var quotes=new HashSet<UUID>();
            var manifest=new StringJoiner(",","[","]");
            for(var r:items){
                if(!refs.add(r.reference())||!claims.add(r.claim())||(r.quote()!=null&&!quotes.add(r.quote())))
                    throw new IllegalArgumentException("duplicate batch item");
                if(r.quote()==null?!s.domestic():!s.foreign())throw new GeneralSecurityException("payout type unavailable");
                var i=new ClaimIntent(r.claim(),s.platform(),r.reference(),s.sponsor(),identity.tag(r.ghanaCard()),r.netGhs(),r.purpose(),r.expires());
                // All fields below are constrained UUIDs, numeric values, enum names, canonical timestamps or hex.
                // Raw customer identifiers never enter this manifest.
                manifest.add("{\"claim\":\""+i.id()+"\",\"reference\":\""+i.platformReference()+"\",\"keyVersion\":"+i.subject().version()+
                    ",\"tag\":\""+i.subject().digest()+"\",\"amount\":\""+i.amount().toPlainString()+"\",\"purpose\":\""+i.purpose().name()+
                    "\",\"expiry\":\""+i.expiresAt()+"\",\"digest\":\""+i.digest(domain)+"\",\"quote\":"+
                    (r.quote()==null?"null":"\""+r.quote()+"\"")+"}");
            }
            var result=batchQuery(c,certificate,batch,manifest.toString());
            if(result.items().size()!=items.size())throw new SQLException("batch receipt incomplete");
            return result;
        });
    }
    public Optional<Batch> batchStatus(String certificate,UUID batch)throws Exception{
        Objects.requireNonNull(batch);
        return transaction(c->{scope(c,certificate);var result=batchQuery(c,certificate,batch,null);
            return result.items().isEmpty()?Optional.empty():Optional.of(result);});
    }
    private static Batch batchQuery(Connection c,String cert,UUID batch,String manifest)throws SQLException{
        try(var p=c.prepareStatement(manifest==null?"SELECT * FROM public.claim_platform_batch_status(?,?)":
                "SELECT * FROM public.claim_platform_batch_submit(?,?,?::jsonb)")){
            p.setString(1,cert);p.setObject(2,batch);if(manifest!=null)p.setString(3,manifest);
            p.setQueryTimeout(Settings.queryTimeoutSeconds());var items=new ArrayList<BatchItem>();
            try(var row=p.executeQuery()){
                while(row.next()){
                    if(items.size()>=MAX_BATCH_ITEMS||row.getInt("ordinal")!=items.size()+1)throw new SQLException("invalid batch result");
                    items.add(new BatchItem(row.getInt("ordinal"),row.getObject("platform_reference",UUID.class),
                        new Status(row.getObject("claim_id",UUID.class),row.getBigDecimal("amount"),
                            row.getObject("expires_at",OffsetDateTime.class).toInstant(),row.getString("state"))));
                }
            }
            return new Batch(batch,items);
        }
    }
    public record FxStatus(UUID quote,UUID claim,UUID reference,String currency,BigDecimal sourceAmount,BigDecimal rate,
        BigDecimal gross,Integer markupBps,BigDecimal markup,BigDecimal net,Instant expires,String state){}
    public FxStatus requestFx(String cert,UUID quote,UUID claim,UUID reference,String currency,BigDecimal source)throws Exception{
        requireIntake();
        return transaction(c->{
            var scope=scope(c,cert);
            if(!scope.foreign())throw new GeneralSecurityException("FX scope unavailable");
            var r=new ClaimFxQuote.Request(quote,claim,scope.platform(),reference,scope.sponsor(),currency,source);
            try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_fx_submit(?,?,?,?,?,?)")){
                p.setString(1,cert);p.setObject(2,r.quote());p.setObject(3,r.claim());p.setObject(4,r.platformReference());
                p.setString(5,r.currency());p.setBigDecimal(6,r.sourceAmount());p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var row=p.executeQuery()){if(!row.next())throw new SQLException("FX request receipt absent");return fxRow(row);}
            }
        });
    }
    public Optional<FxStatus> fxStatus(String cert,UUID quote)throws Exception{
        Objects.requireNonNull(quote);
        return transaction(c->{
            if(!scope(c,cert).foreign())throw new GeneralSecurityException("FX scope unavailable");
            try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_fx_status(?,?)")){
                p.setString(1,cert);p.setObject(2,quote);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var row=p.executeQuery()){return row.next()?Optional.of(fxRow(row)):Optional.empty();}
            }
        });
    }
    public record WebhookStatus(UUID event,UUID claim,UUID reference,String kind,Instant occurred,long attempts,String state,Instant acknowledged){}
    public Optional<WebhookStatus> webhookStatus(String cert,UUID event)throws Exception{
        Objects.requireNonNull(event);
        return transaction(c->{
            scope(c,cert);
            try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_webhook_status(?,?)")){
                p.setString(1,cert);p.setObject(2,event);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){
                    if(!r.next())return Optional.empty();
                    var ack=r.getObject("acknowledged_at",OffsetDateTime.class);
                    return Optional.of(new WebhookStatus(r.getObject("event_id",UUID.class),r.getObject("claim_id",UUID.class),
                        r.getObject("platform_reference",UUID.class),r.getString("kind"),r.getObject("occurred_at",OffsetDateTime.class).toInstant(),
                        r.getLong("attempts"),r.getString("state"),ack==null?null:ack.toInstant()));
                }
            }
        });
    }
    private static FxStatus fxRow(ResultSet r)throws SQLException{
        var expiry=r.getObject("expires_at",OffsetDateTime.class);
        return new FxStatus(r.getObject("quote_id",UUID.class),r.getObject("claim_id",UUID.class),r.getObject("platform_reference",UUID.class),
            r.getString("currency"),r.getBigDecimal("source_amount"),r.getBigDecimal("rate"),r.getBigDecimal("gross_ghs"),
            r.getObject("markup_bps",Integer.class),r.getBigDecimal("markup_ghs"),r.getBigDecimal("net_ghs"),expiry==null?null:expiry.toInstant(),r.getString("state"));
    }
    private static Scope scope(Connection c,String cert)throws Exception{
        if(cert==null||!cert.matches("[0-9a-f]{64}"))throw new GeneralSecurityException("invalid peer");
        try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_auth(?)")){
            p.setString(1,cert);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())throw new GeneralSecurityException("platform unavailable");
                return new Scope(row.getString(1),row.getString(2),row.getBoolean(3),row.getBoolean(4));
            }
        }
    }
    private static Optional<Status> read(Connection c,String cert,UUID reference)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_status(?,?)")){
            p.setString(1,cert);p.setObject(2,reference);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())return Optional.empty();
                var result=new Status(row.getObject(1,UUID.class),row.getBigDecimal(2),row.getObject(3,OffsetDateTime.class).toInstant(),row.getString(4));
                return Optional.of(result);
            }
        }
    }
    @FunctionalInterface private interface Operation<T>{T run(Connection c)throws Exception;}
    private <T>T transaction(Operation<T> op)throws Exception{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                // Enforce the selected service mode below transport, including startup and reconnects.
                try(var p=c.prepareStatement(monitoring?"SELECT public.claim_platform_reader_ok()":"SELECT public.claim_intake_role_ok()")){
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){if(!r.next()||!r.getBoolean(1))throw new SQLException("exclusive platform role required","42501");}
                }
                T result=op.run(c);c.commit();return result;
            }
            catch(Exception e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
}
