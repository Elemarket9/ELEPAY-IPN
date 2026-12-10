package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.proof.ParticipantClient;
import javax.net.ssl.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.time.Duration;
import java.util.*;

/** Partner-side funding transport. The institution obtains independent approval and signatures before use.
 * No automatic renewal, replay or inference of reservation from the authorization receipt. */
public final class SponsorFundingClient {
    public enum Outcome { AUTHORIZED_NOT_RESERVED, UNKNOWN }
    private final URI origin;
    private final String sponsor,fingerprint;
    private final SponsorFundingJournal journal;
    private final HttpClient http;
    private final Duration timeout;
    public SponsorFundingClient(URI origin,String sponsor,String fingerprint,SSLContext mutualTls,
            Duration timeout,SponsorFundingJournal journal){
        if(!"https".equals(origin.getScheme())||origin.getHost()==null||origin.getUserInfo()!=null||
            origin.getQuery()!=null||origin.getFragment()!=null||!(origin.getPath().isEmpty()||origin.getPath().equals("/")))
            throw new IllegalArgumentException("HTTPS authority origin required");
        ParticipantProtocol.validateActor(sponsor);
        if(!fingerprint.matches("[0-9a-f]{64}")||timeout.isNegative()||timeout.isZero()||timeout.compareTo(Duration.ofSeconds(Settings.get(Settings.Key.CLIENT_MAX_TIMEOUT_SECONDS)))>0)
            throw new IllegalArgumentException("invalid transport settings");
        this.origin=origin;this.sponsor=sponsor;this.fingerprint=fingerprint;this.timeout=timeout;
        this.journal=Objects.requireNonNull(journal);
        var tls=new SSLParameters();tls.setProtocols(new String[]{"TLSv1.3"});tls.setEndpointIdentificationAlgorithm("HTTPS");
        http=HttpClient.newBuilder().sslContext(Objects.requireNonNull(mutualTls)).sslParameters(tls)
            .connectTimeout(timeout).version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build();
    }
    public Outcome submitOnce(ClaimFundingAuthorization.Request r)throws IOException,InterruptedException{
        Objects.requireNonNull(r);
        if(!sponsor.equals(r.sponsor())||!fingerprint.equals(r.certificateFingerprint()))throw new IllegalArgumentException("sponsor credentials mismatch");
        // Nothing reaches the network until BOTH original identifiers and signed terms are durable.
        if(!journal.reserveOnce(r))return Outcome.UNKNOWN;
        byte[] body=SponsorFundingService.encode(r);
        try{
            var request=HttpRequest.newBuilder(origin.resolve(SponsorFundingService.PATH)).timeout(timeout)
                .header("Content-Type","text/plain; charset=us-ascii").header("Accept","application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
            var response=ParticipantClient.sendBounded(http,request,timeout);
            if(!response.headers().firstValue("Content-Type").orElse("").equalsIgnoreCase("application/json; charset=utf-8"))
                return Outcome.UNKNOWN;
            return classify(response.statusCode(),response.body(),r);
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw interrupted;}
        catch(IOException uncertain){return Outcome.UNKNOWN;}
        finally{Arrays.fill(body,(byte)0);}
    }
    public enum FxOutcome { FX_EXECUTION_RECORDED, UNKNOWN }
    public FxOutcome submitFxExecution(FxExecutionEvidence e,byte[] partnerPq,byte[] partnerEc,byte[] sponsorPq,byte[] sponsorEc)
            throws IOException,InterruptedException{
        Objects.requireNonNull(e);
        if(!sponsor.equals(e.request().sponsor()))throw new IllegalArgumentException("sponsor mismatch");
        byte[] body=SponsorFundingService.encodeFxExecution(e,partnerPq,partnerEc,sponsorPq,sponsorEc);
        try{
            var request=HttpRequest.newBuilder(origin.resolve(SponsorFundingService.FX_EXECUTION_PATH)).timeout(timeout)
                .header("Content-Type","text/plain; charset=us-ascii").header("Accept","application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
            var response=ParticipantClient.sendBounded(http,request,timeout);
            if(!response.headers().firstValue("Content-Type").orElse("").equalsIgnoreCase("application/json; charset=utf-8"))
                return FxOutcome.UNKNOWN;
            return response.statusCode()==200&&Arrays.equals(response.body(),SponsorFundingService.fxExecutionReceipt(e).getBytes(StandardCharsets.US_ASCII))
                ?FxOutcome.FX_EXECUTION_RECORDED:FxOutcome.UNKNOWN;
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw interrupted;}
        catch(IOException uncertain){return FxOutcome.UNKNOWN;}
        finally{Arrays.fill(body,(byte)0);}
    }
    public Optional<ClaimFundingAuthorization.Request> original(UUID claim)throws IOException{return journal.original(claim);}
    public static Outcome classify(int status,byte[] body,ClaimFundingAuthorization.Request r){
        return status==200&&Arrays.equals(body,SponsorFundingService.receipt(r).getBytes(StandardCharsets.US_ASCII))
            ?Outcome.AUTHORIZED_NOT_RESERVED:Outcome.UNKNOWN;
    }
}
