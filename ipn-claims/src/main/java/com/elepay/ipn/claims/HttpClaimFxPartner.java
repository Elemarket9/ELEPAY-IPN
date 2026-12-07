package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.SigningDomain;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;

/** Fixed, operator-configured HTTPS endpoint for the ELEPAY signed FX offer protocol.
 * Production TLS client identity and server trust must be provisioned in the supplied SSLContext.
 * Never accepts an endpoint from a payout request, follows redirects, or caches offers. */
public final class HttpClaimFxPartner implements ClaimFxQuote.Partner,AutoCloseable{
    private static final int MAX_RESPONSE_BYTES=8192; // Wire format ceiling, not an operational setting.
    private final HttpClient client;private final URI endpoint;private final Duration timeout;
    private final String expectedPartner;private final SigningDomain domain;
    public HttpClaimFxPartner(URI endpoint,String expectedPartner,SSLContext tls,Duration timeout,SigningDomain domain){
        this.endpoint=Objects.requireNonNull(endpoint);this.expectedPartner=Objects.requireNonNull(expectedPartner);
        this.timeout=Objects.requireNonNull(timeout);this.domain=Objects.requireNonNull(domain);
        if(!"https".equalsIgnoreCase(endpoint.getScheme())||endpoint.getHost()==null||endpoint.getUserInfo()!=null||
            endpoint.getFragment()!=null||endpoint.getQuery()!=null||!expectedPartner.matches("FXP-[A-Z0-9-]{1,28}")||
            timeout.isNegative()||timeout.isZero())throw new IllegalArgumentException("FX endpoint configuration");
        var parameters=new SSLParameters();parameters.setProtocols(new String[]{"TLSv1.3"});parameters.setEndpointIdentificationAlgorithm("HTTPS");
        client=HttpClient.newBuilder().sslContext(Objects.requireNonNull(tls)).sslParameters(parameters).connectTimeout(timeout)
            .followRedirects(HttpClient.Redirect.NEVER).build();
    }
    @Override public ClaimFxQuote.Offer fetch(ClaimFxQuote.Request request)throws Exception{
        var http=HttpRequest.newBuilder(endpoint).timeout(timeout).header("Content-Type","text/plain; charset=us-ascii")
            .header("Accept","text/plain").header("Cache-Control","no-store")
            .POST(HttpRequest.BodyPublishers.ofByteArray(request.statement(domain))).build();
        var future=client.sendAsync(http,info->new BoundedBody());
        HttpResponse<byte[]> response;
        try{response=future.get(timeout.toNanos(),TimeUnit.NANOSECONDS);}
        catch(InterruptedException e){future.cancel(true);Thread.currentThread().interrupt();throw e;}
        catch(TimeoutException e){future.cancel(true);throw new IOException("FX partner response deadline",e);}
        if(response.statusCode()!=200||response.sslSession().isEmpty()||
            !"TLSv1.3".equals(response.sslSession().orElseThrow().getProtocol()))throw new IOException("FX partner unavailable");
        return decode(response.body(),expectedPartner);
    }
    public static ClaimFxQuote.Offer decode(byte[] bytes,String expectedPartner)throws IOException{
        if(bytes==null||bytes.length>MAX_RESPONSE_BYTES)throw new IOException("FX offer size");
        for(byte b:bytes)if(b!=10&&(b<32||b>126))throw new IOException("FX offer encoding");
        String[] fields=new String(bytes,StandardCharsets.US_ASCII).split("\n",-1);
        if(fields.length!=8||!fields[0].equals(expectedPartner)||!fields[3].matches("[0-9]{1,16}\\.[0-9]{8}"))
            throw new IOException("FX offer format");
        try{
            var id=UUID.fromString(fields[2]);var issued=Instant.parse(fields[4]);var expires=Instant.parse(fields[5]);
            if(!id.toString().equals(fields[2])||!issued.toString().equals(fields[4])||!expires.toString().equals(fields[5]))
                throw new IllegalArgumentException("noncanonical offer");
            var d=Base64.getDecoder();
            return new ClaimFxQuote.Offer(fields[0],fields[1],id,new BigDecimal(fields[3]),issued,expires,d.decode(fields[6]),d.decode(fields[7]));
        }catch(RuntimeException invalid){throw new IOException("invalid FX offer",invalid);}
    }
    @Override public void close(){client.close();}
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]>{
        private final CompletableFuture<byte[]> result=new CompletableFuture<>();
        private final ByteArrayOutputStream out=new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        @Override public CompletionStage<byte[]> getBody(){return result;}
        @Override public void onSubscribe(Flow.Subscription value){if(subscription!=null){value.cancel();return;}subscription=value;value.request(1);}
        @Override public void onNext(List<ByteBuffer> buffers){
            for(var buffer:buffers){
                if(buffer.remaining()>MAX_RESPONSE_BYTES-out.size()){
                    subscription.cancel();result.completeExceptionally(new IOException("FX offer too large"));return;
                }
                byte[] bytes=new byte[buffer.remaining()];buffer.get(bytes);out.writeBytes(bytes);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable error){result.completeExceptionally(error);}
        @Override public void onComplete(){result.complete(out.toByteArray());}
    }
}
