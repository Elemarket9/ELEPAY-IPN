package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.ParticipantProtocol;
import java.net.URI;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import javax.net.ssl.SSLContext;

/** Bank-side native transport. No database, server private keys, automatic payment retry or finality inference. */
public final class ParticipantClient {
    public enum Operation {
        CREDIT("/v1/messages","pacs.008"), DECISION("/v1/messages","pacs.002"),
        INQUIRY("/v1/messages","pacs.028"), RETURN("/v1/messages","pacs.004"),
        RECALL("/v1/messages","camt.056"), RECALL_RESOLUTION("/v1/messages","camt.029"),
        RTP("/v1/messages","pain.013"), RTP_DECISION("/v1/messages","pain.014"),
        STATUS("/v1/requests/status","ipn.status"), EVENTS("/v1/events","ipn.events"),
        DELIVERY("/v1/delivery","ipn.delivery"), DIRECTORY("/v1/participants","ipn.directory.list"),
        RESOLVE("/v1/participants/resolve","ipn.directory"), COP_REQUEST("/v1/cop/request","ipn.cop.request"),
        COP_PENDING("/v1/cop/pending","ipn.cop.pending"), COP_ANSWER("/v1/cop/answer","ipn.cop.answer"),
        COP_STATUS("/v1/cop/status","ipn.cop.status"), LIQUIDITY("/v1/liquidity","ipn.liquidity"),
        LIQUIDITY_ALERTS("/v1/liquidity/alerts","ipn.liquidity.alerts"),
        LIQUIDITY_FORECAST("/v1/liquidity/forecast","ipn.liquidity.forecast"), FINALITY("/v1/finality","ipn.finality"),
        SETTLEMENT_PROOF("/v1/settlement-proof","ipn.settlement.proof"),
        RISK_ALERTS("/v1/risk/customer-alerts","ipn.customer.alerts"),
        REVIEW("/v1/risk/customer-review","ipn.customer.review"),
        REVIEW_STATUS("/v1/risk/customer-review/status","ipn.customer.review.status"),
        CLAIM_LOOKUP("/v1/claims/lookup","ipn.claim.lookup"),
        CLAIM_REDEEM("/v1/claims/redeem","ipn.claim.redeem"),
        CLAIM_CREDIT("/v1/claims/credit","ipn.claim.credit.submit"),
        CLAIM_RESULT("/v1/claims/result","ipn.claim.result"),
        CLAIM_LOCAL_DISPATCH("/v1/claims/local-dispatch","ipn.claim.local.dispatch"),
        CLAIM_STATUS("/v1/claims/status","ipn.claim.status"),
        DISPUTES_LIST("/v1/disputes/list","ipn.disputes.list"),
        DISPUTES_GET("/v1/disputes/get","ipn.disputes.get"),
        DISPUTES_EVIDENCE_SUBMIT("/v1/disputes/evidence","ipn.disputes.evidence.submit"),
        DISPUTES_EVIDENCE_LIST("/v1/disputes/evidence/list","ipn.disputes.evidence.list"),
        DISPUTES_ESCALATE("/v1/disputes/escalate","ipn.disputes.escalate"),
        FRAUD_MARK_SUBMIT("/v1/fraud/marks","ipn.fraud.mark.submit"),
        FRAUD_MARK_RETRACT("/v1/fraud/marks/retract","ipn.fraud.mark.retract"),
        FRAUD_MARK_DISPUTE("/v1/fraud/marks/dispute","ipn.fraud.mark.dispute"),
        FRAUD_MARK_QUERY("/v1/fraud/marks/query","ipn.fraud.mark.query"),
        SPONSOR_INDIRECT_LIST("/v1/sponsor/indirects","ipn.sponsor.indirect.list"),
        SPONSOR_INDIRECT_SUSPEND("/v1/sponsor/indirects/suspend","ipn.sponsor.indirect.suspend"),
        SPONSOR_INDIRECT_RESUME("/v1/sponsor/indirects/resume","ipn.sponsor.indirect.resume"),
        SPONSOR_INDIRECT_LIMITS("/v1/sponsor/indirects/limits","ipn.sponsor.indirect.limits");
        private final String path, code;
        Operation(String path,String code){this.path=path;this.code=code;}
        public String path(){return path;}
        public String code(){return code;}
    }
    /** Institution supplies its own HSM/provider implementation; the transport never exports private keys. */
    public interface Signer {
        byte[] pq(byte[] input)throws GeneralSecurityException;
        byte[] ec(byte[] input)throws GeneralSecurityException;
    }
    /** Must resolve current, independently provisioned participant-specific response key metadata. */
    public interface Trust { ResponseKey resolve(String keyId)throws GeneralSecurityException; }
    public record ResponseKey(String id,PublicKey pq,PublicKey ec,Instant from,Instant until,boolean revoked){}
    public record Prepared(Operation operation,HybridVerifier.Message message,byte[] pq,byte[] ec){
        public Prepared { Objects.requireNonNull(operation);Objects.requireNonNull(message);
            if(!operation.code.equals(message.operation()))throw new IllegalArgumentException("operation mismatch");
            pq=pq.clone();ec=ec.clone(); }
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public record VerifiedResponse(int status,byte[] body){
        public VerifiedResponse{body=body.clone();}
        @Override public byte[] body(){return body.clone();}
        /** Transport admission is never financial finality. */
        public boolean queued(){return status==202;}
    }
    private final URI origin;
    private final String participant,keyId;
    private final SigningDomain domain;
    private final Clock clock;
    private final Signer signer;
    private final Trust trust;
    private final HttpClient http;
    private final Duration timeout;
    public ParticipantClient(URI origin,String participant,String keyId,SigningDomain domain,Clock clock,
                             SSLContext mutualTls,Signer signer,Trust trust,Duration timeout){
        if(!"https".equals(origin.getScheme())||origin.getHost()==null||origin.getUserInfo()!=null||
            origin.getQuery()!=null||origin.getFragment()!=null||!(origin.getPath().isEmpty()||origin.getPath().equals("/")))
            throw new IllegalArgumentException("HTTPS gateway origin required");
        if(timeout.isZero()||timeout.isNegative()||timeout.compareTo(Duration.ofSeconds(Settings.get(Settings.Key.CLIENT_MAX_TIMEOUT_SECONDS)))>0)
            throw new IllegalArgumentException("invalid timeout");
        this.origin=origin;this.participant=Objects.requireNonNull(participant);this.keyId=Objects.requireNonNull(keyId);
        this.domain=Objects.requireNonNull(domain);this.clock=Objects.requireNonNull(clock);
        this.signer=Objects.requireNonNull(signer);this.trust=Objects.requireNonNull(trust);this.timeout=timeout;
        var tls=new javax.net.ssl.SSLParameters();tls.setProtocols(new String[]{"TLSv1.3"});tls.setEndpointIdentificationAlgorithm("HTTPS");
        this.http=HttpClient.newBuilder().sslContext(Objects.requireNonNull(mutualTls)).sslParameters(tls)
            .connectTimeout(timeout).version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build();
    }
    /** Persist the exact Prepared envelope before first submission; never generate a new UUID on ambiguous admission. */
    public Prepared prepare(Operation op,byte[] body)throws GeneralSecurityException{
        return prepareWithId(op,body,UUID.randomUUID());
    }
    /** Only the review connector may bind the transport UUID to a durable, independently issued grant. */
    public Prepared prepareReview(UUID id,byte[] body)throws GeneralSecurityException{
        com.elepay.ipn.kernel.ParticipantProtocol.validateBody("ipn.customer.review",body);
        return prepareWithId(Operation.REVIEW,body,id);
    }
    /** Only the separate institution evidence connector may bind an independently approved claim request ID. */
    public Prepared prepareClaimSubmission(Operation op,UUID id,byte[] body)throws GeneralSecurityException{
        if(!ParticipantProtocol.CLAIM_SUBMISSIONS.contains(op.code()))throw new IllegalArgumentException("claim submission only");
        ParticipantProtocol.validateBody(op.code(),body);
        return prepareWithId(op,body,Objects.requireNonNull(id));
    }
    private Prepared prepareWithId(Operation op,byte[] body,UUID id)throws GeneralSecurityException{
        var msg=new HybridVerifier.Message(participant,keyId,op.code,id,clock.instant(),body);
        requireCommand(op,msg.body());
        byte[] input=HybridVerifier.signingInput(msg,domain);
        return new Prepared(op,msg,signer.pq(input.clone()),signer.ec(input.clone()));
    }
    private static void requireCommand(Operation op,byte[] body){
        if(op.code.startsWith("ipn.claim."))ParticipantProtocol.validateBody(op.code,body);
        else if(!op.path.equals("/v1/messages")&&body.length>ProtocolLimits.MAX_COMMAND_BYTES)
            throw new IllegalArgumentException("command too large");
    }
    public VerifiedResponse send(Prepared prepared)throws java.io.IOException,InterruptedException,GeneralSecurityException{
        var m=prepared.message();
        if(!participant.equals(m.participant())||!keyId.equals(m.keyId())||
            Duration.between(clock.instant(),m.timestamp()).abs().compareTo(ProtocolLimits.MAX_SIGNATURE_SKEW)>0)
            throw new GeneralSecurityException("wrong participant/key or stale envelope; query original request status");
        var body=m.body();
        requireCommand(prepared.operation(),body);
        var b64=Base64.getEncoder();
        var request=HttpRequest.newBuilder(origin.resolve(prepared.operation().path)).timeout(timeout)
            .header("Content-Type","application/octet-stream").header("X-IPN-Operation",m.operation())
            .header("X-IPN-Key",m.keyId()).header("X-IPN-Request",m.requestId().toString())
            .header("X-IPN-Time",m.timestamp().toString()).header("X-IPN-PQ",b64.encodeToString(prepared.pq()))
            .header("X-IPN-EC",b64.encodeToString(prepared.ec())).POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        var response=sendBounded(http,request,timeout);
        try{
            var h=response.headers();String id=one(h,"X-IPN-Response-Key");
            var proof=new NativeResponseSigner.Proof(id,Instant.parse(one(h,"X-IPN-Response-Time")),
                Base64.getDecoder().decode(one(h,"X-IPN-Response-PQ")),Base64.getDecoder().decode(one(h,"X-IPN-Response-EC")));
            var key=trust.resolve(id);
            verifyResponse(domain,clock.instant(),m,response.statusCode(),response.body(),proof,key);
            return new VerifiedResponse(response.statusCode(),response.body());
        }catch(RuntimeException e){throw new GeneralSecurityException("unverified response; payment outcome unknown",e);}
    }
    public static void verifyResponse(SigningDomain domain,Instant now,HybridVerifier.Message request,int status,
                                      byte[] body,NativeResponseSigner.Proof proof,ResponseKey key)throws GeneralSecurityException{
        if(key==null||!NativeResponseSigner.verifyBound(request.participant(),key.id(),key.pq(),key.ec(),key.from(),key.until(),
            key.revoked(),now,request,status,body,proof,domain))
            throw new GeneralSecurityException("unverified response; payment outcome unknown");
    }
    private static String one(HttpHeaders h,String name)throws GeneralSecurityException{
        var values=h.allValues(name);if(values.size()!=1)throw new GeneralSecurityException("missing or ambiguous response proof");
        return values.getFirst();
    }
    /**
     * Shared bounded response transport; callers still enforce TLS, endpoint and response authentication.
     * Deadline covers the entire response, not only headers. Never retries an ambiguous request.
     */
    public static HttpResponse<byte[]> sendBounded(HttpClient client,HttpRequest request,Duration timeout)
            throws java.io.IOException,InterruptedException{
        return awaitResponse(client.sendAsync(request,info->boundedReply()),timeout);
    }
    static HttpResponse<byte[]> awaitResponse(CompletableFuture<HttpResponse<byte[]>> future,Duration timeout)
            throws java.io.IOException,InterruptedException{
        try{return future.get(timeout.toNanos(),TimeUnit.NANOSECONDS);}
        catch(TimeoutException expired){
            var failure=new HttpTimeoutException("IPN response deadline exceeded; outcome unknown");
            failure.initCause(expired);throw failure;
        }catch(ExecutionException failure){
            if(failure.getCause() instanceof java.io.IOException io)throw io;
            throw new java.io.IOException("IPN response unavailable; outcome unknown",failure.getCause());
        }finally{if(!future.isDone())future.cancel(true);}
    }
    static HttpResponse.BodySubscriber<byte[]> boundedReply(){
        int maxReply=Settings.getInt(Settings.Key.CLIENT_MAX_REPLY_BYTES);
        var delegate=HttpResponse.BodySubscribers.ofByteArray();
        return new HttpResponse.BodySubscriber<>(){
            private Flow.Subscription subscription;private long received;private boolean failed;
            public CompletionStage<byte[]> getBody(){return delegate.getBody();}
            public void onSubscribe(Flow.Subscription s){subscription=s;delegate.onSubscribe(s);}
            public void onNext(List<ByteBuffer> buffers){
                if(failed)return;
                for(var b:buffers){received+=b.remaining();if(received>maxReply){failed=true;subscription.cancel();
                    delegate.onError(new java.io.IOException("IPN response exceeds size limit"));return;}}
                delegate.onNext(buffers);
            }
            public void onError(Throwable t){if(!failed)delegate.onError(t);}
            public void onComplete(){if(!failed)delegate.onComplete();}
        };
    }
}
