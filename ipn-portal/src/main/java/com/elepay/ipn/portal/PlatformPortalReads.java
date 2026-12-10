package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.Settings;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.*;

/** Fixed platform status paths only. Upstream responses are authenticated by mTLS,
 * not the separately signed native bank response protocol. */
public final class PlatformPortalReads {
    public enum Kind{
        PAYOUT("payout","/v1/payouts/status"),BATCH("batch","/v1/payouts/batches/status"),
        FX("fx","/v1/fx/quotes/status"),WEBHOOK("webhook","/v1/webhooks/status");
        private final String code,path;
        Kind(String code,String path){this.code=code;this.path=path;}
        public String code(){return code;}
        public String path(){return path;}
        public static Kind parse(String value){
            for(var k:values())if(k.code.equals(value))return k;
            throw new IllegalArgumentException("unknown platform status");
        }
    }
    public record Reply(int status,byte[] body){
        public Reply{body=body.clone();}
        @Override public byte[] body(){return body.clone();}
    }
    @FunctionalInterface public interface Transport{Reply read(Kind kind,String reference)throws Exception;}
    private final Transport transport;private final Clock clock;
    public PlatformPortalReads(Transport transport,Clock clock){this.transport=Objects.requireNonNull(transport);this.clock=Objects.requireNonNull(clock);}
    private static String uuid(String value){
        if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("canonical UUID required");return value;
    }
    public String lookup(Kind kind,String scope,String reference)throws Exception{
        Objects.requireNonNull(kind);uuid(scope);uuid(reference);
        Reply reply=transport.read(kind,reference);
        byte[] body=reply.body();
        boolean absent=reply.status()==404&&Arrays.equals(body,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.US_ASCII));
        if(!absent&&(reply.status()!=200||body.length==0||body.length>Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES)))throw new IOException("platform status unavailable");
        return "{\"schema\":\"ipn-platform-status-v1\",\"scope\":\""+scope+"\",\"reference\":\""+reference+
            "\",\"kind\":\""+kind.code+"\",\"asOf\":\""+clock.instant()+"\",\"outcome\":\""+(absent?"absent":"found")+
            "\",\"bodyBase64\":\""+(absent?"":Base64.getEncoder().encodeToString(body))+"\"}";
    }
}
