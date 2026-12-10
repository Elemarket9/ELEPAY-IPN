package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.Settings;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.List;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/** Server-side client for an onboarded platform. Separate TLS identities for intake and monitoring;
 * never put this client, its credentials or unredacted request data in a browser. */
public final class PlatformPayoutClient {
    public enum Purpose {
        REMITTANCE,CREATOR_EARNINGS,FREELANCER_EARNINGS,SALARY,MERCHANT_SETTLEMENT,GOVERNMENT_DISBURSEMENT,OTHER_APPROVED_PAYOUT
    }
    public enum Status {
        PENDING_FUNDING,AWAITING_FX_EXECUTION,FUNDING_AUTHORIZED,RESERVED,INTENT_EXPIRED,
        EXPIRY_PENDING_RELEASE,EXPIRED,INTERBANK_PENDING,PENDING_INQUIRY,INTERBANK_SETTLED,
        REJECTED,BENEFICIARY_CREDIT_ATTESTED,LOCAL_PENDING,LOCAL_CREDIT_ATTESTED,LOCAL_COMPLETED,LOCAL_NONCREDIT_ATTESTED;
        public boolean beneficiaryCreditConfirmed(){return this==BENEFICIARY_CREDIT_ATTESTED||this==LOCAL_COMPLETED;}
    }
    /** Persist this non-identity correlation tuple before sending, for the later monitoring inquiry. */
    public record Reference(UUID claimId,UUID platformReference,BigDecimal amount,Instant expiresAt){
        public Reference{
            Objects.requireNonNull(claimId);Objects.requireNonNull(platformReference);
            amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
            if(Objects.requireNonNull(expiresAt).getNano()%1000!=0)throw new IllegalArgumentException("microsecond expiry required");
        }
    }
    /** Deliberately redacted if logged accidentally. Never persist the national ID number to retry. */
    public record Instruction(Reference reference,String ghanaCard,Purpose purpose,UUID quoteId){
        public Instruction{
            Objects.requireNonNull(reference);Objects.requireNonNull(purpose);
            if(ghanaCard==null||!Settings.identityIdPattern().matcher(ghanaCard).matches())
                throw new IllegalArgumentException("canonical "+Settings.identitySchemeLabel()+" format required");
        }
        @Override public String toString(){return "Instruction[redacted]";}
        byte[] wire(){
            return String.join("\n",reference.claimId().toString(),reference.platformReference().toString(),ghanaCard,
                reference.amount().toPlainString(),purpose.name(),reference.expiresAt().toString(),
                quoteId==null?"-":quoteId.toString()).getBytes(StandardCharsets.US_ASCII);
        }
    }
    public record Receipt(Reference reference,Status status){}
    // The native response is a fixed object of unescaped, constrained strings; reject drift or duplicate fields.
    private static Pattern resultPattern(){
        return Pattern.compile(
            "\\{\"claimId\":\"([0-9a-f-]{36})\",\"amount\":\"([0-9]{1,16}(?:\\.[0-9]{1,4})?)\","+
            "\"currency\":\""+Settings.settlementCurrency()+"\",\"expiresAt\":\"([0-9TZ:.-]{1,40})\",\"status\":\"([A-Z_]{1,40})\"}");
    }
    private final URI origin;
    private final HttpClient client;
    private final Duration timeout;
    private final boolean monitoring;
    private PlatformPayoutClient(URI origin,SSLContext tls,Duration timeout,boolean monitoring){
        Objects.requireNonNull(origin);Objects.requireNonNull(timeout);
        if(!"https".equals(origin.getScheme())||origin.getHost()==null||origin.getRawUserInfo()!=null
            ||origin.getRawQuery()!=null||origin.getRawFragment()!=null
            ||!(origin.getRawPath().isEmpty()||"/".equals(origin.getRawPath())))
            throw new IllegalArgumentException("HTTPS platform origin required");
        if(timeout.isZero()||timeout.isNegative()||timeout.compareTo(Duration.ofSeconds(Settings.Key.PORTAL_REQUEST_TIMEOUT_SECONDS.max()))>0)
            throw new IllegalArgumentException("invalid timeout");
        var parameters=new SSLParameters();parameters.setProtocols(new String[]{"TLSv1.3"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        this.client=HttpClient.newBuilder().sslContext(Objects.requireNonNull(tls)).sslParameters(parameters)
            .connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build();
        this.origin=origin;this.timeout=timeout;this.monitoring=monitoring;
    }
    public static PlatformPayoutClient intake(URI origin,SSLContext tls,Duration timeout){
        return new PlatformPayoutClient(origin,tls,timeout,false);
    }
    public static PlatformPayoutClient monitoring(URI origin,SSLContext tls,Duration timeout){
        return new PlatformPayoutClient(origin,tls,timeout,true);
    }
    /** No application-level retry. A 202 acknowledges intake, not a credit. Use the original reference on uncertainty. */
    public Receipt submit(Instruction instruction)throws IOException,InterruptedException{
        if(monitoring)throw new IllegalStateException("monitoring client cannot submit payouts");
        Objects.requireNonNull(instruction);
        var reply=post("/v1/payouts",instruction.wire());
        if(reply.statusCode()!=202)throw unavailable(reply.statusCode());
        return parse(reply.body(),instruction.reference());
    }
    public static int maxBatchItems(){return Settings.getInt(Settings.Key.CLAIM_PLATFORM_MAX_BATCH_ITEMS);}
    public static final int MAX_BATCH_ITEMS=maxBatchItems();
    public record BatchReceipt(UUID batchId,List<Receipt> items){
        public BatchReceipt{items=List.copyOf(items);}
    }
    /** Same atomic native batch operation; never decompose into individual submissions. */
    public BatchReceipt submitBatch(UUID batch,List<Instruction> instructions)throws IOException,InterruptedException{
        if(monitoring)throw new IllegalStateException("monitoring client cannot submit batches");
        Objects.requireNonNull(batch);
        var items=List.copyOf(instructions);
        validateBatch(items);
        var body=new StringBuilder(batch.toString());
        for(var item:items){
            byte[] wire=item.wire();
            try{body.append('\n').append(new String(wire,StandardCharsets.US_ASCII).replace('\n','|'));}
            finally{java.util.Arrays.fill(wire,(byte)0);}
        }
        var reply=post("/v1/payouts/batches",body.toString().getBytes(StandardCharsets.US_ASCII));
        if(reply.statusCode()!=202)throw unavailable(reply.statusCode());
        return parseBatchReceipt(reply.body(),batch,items.stream().map(Instruction::reference).toList());
    }
    static void validateBatch(List<Instruction> items){
        if(items.isEmpty()||items.size()>maxBatchItems())throw new IllegalArgumentException("batch size");
        var claims=new HashSet<UUID>();var refs=new HashSet<UUID>();var quotes=new HashSet<UUID>();
        for(var item:items)if(!claims.add(item.reference().claimId())||!refs.add(item.reference().platformReference())||
            (item.quoteId()!=null&&!quotes.add(item.quoteId())))throw new IllegalArgumentException("duplicate batch reference");
    }
    static BatchReceipt parseBatchReceipt(byte[] bytes,UUID batch,List<Reference> expected)throws IOException{
        int maxItems=maxBatchItems();
        if(bytes.length>Math.max(65536,maxItems*656)||expected.isEmpty()||expected.size()>maxItems)throw new IOException("invalid batch receipt");
        String text=new String(bytes,StandardCharsets.US_ASCII);
        String prefix="{\"batchId\":\""+batch+"\",\"items\":[";
        if(!text.startsWith(prefix)||!text.endsWith("]}"))throw new IOException("batch correlation mismatch");
        String rest=text.substring(prefix.length(),text.length()-2);
        var receipts=new ArrayList<Receipt>();
        for(int i=0;i<expected.size();i++){
            var ref=expected.get(i);
            String item=(i==0?"":",")+"{\"ordinal\":"+(i+1)+",\"reference\":\""+ref.platformReference()+"\",\"payout\":";
            if(!rest.startsWith(item))throw new IOException("batch item correlation mismatch");
            rest=rest.substring(item.length());
            int end=rest.indexOf('}');
            if(end<0||end+1>=rest.length()||rest.charAt(end+1)!='}')throw new IOException("invalid batch item");
            receipts.add(parse(rest.substring(0,end+1).getBytes(StandardCharsets.US_ASCII),ref));
            rest=rest.substring(end+2);
        }
        if(!rest.isEmpty())throw new IOException("unexpected batch items");
        return new BatchReceipt(batch,receipts);
    }
    public Optional<Receipt> status(Reference reference)throws IOException,InterruptedException{
        if(!monitoring)throw new IllegalStateException("separate monitoring client required");
        Objects.requireNonNull(reference);
        var reply=post("/v1/payouts/status",reference.platformReference().toString().getBytes(StandardCharsets.US_ASCII));
        if(reply.statusCode()==404&&"{\"error\":\"not_found\"}".equals(new String(reply.body(),StandardCharsets.US_ASCII)))return Optional.empty();
        if(reply.statusCode()!=200)throw unavailable(reply.statusCode());
        return Optional.of(parse(reply.body(),reference));
    }
    private HttpResponse<byte[]> post(String path,byte[] body)throws IOException,InterruptedException{
        var request=HttpRequest.newBuilder(origin.resolve(path)).timeout(timeout)
            .header("Content-Type","text/plain; charset=us-ascii")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        try{return ParticipantClient.sendBounded(client,request,timeout);}
        finally{java.util.Arrays.fill(body,(byte)0);}
    }
    private static Receipt parse(byte[] body,Reference expected)throws IOException{
        if(body.length>512)throw new IOException("invalid platform response; outcome unknown");
        var match=resultPattern().matcher(new String(body,StandardCharsets.US_ASCII));
        if(!match.matches())throw new IOException("invalid platform response; outcome unknown");
        try{
            if(!expected.claimId().toString().equals(match.group(1))||Money.parse(match.group(2)).compareTo(expected.amount())!=0
                ||!expected.expiresAt().equals(Instant.parse(match.group(3))))throw new IOException("platform response does not match original payout");
            return new Receipt(expected,Status.valueOf(match.group(4)));
        }catch(RuntimeException invalid){throw new IOException("invalid platform response; outcome unknown");}
    }
    private static IOException unavailable(int code){
        return new IOException("platform returned HTTP "+code+"; check the original reference before taking action");
    }
}
