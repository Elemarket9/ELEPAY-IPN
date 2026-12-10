package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.Pattern;

/** National identity identifiers never enter storage. Use a distinct non-exportable MAC key for each version/network. */
public final class ClaimIdentity {
    private static final Pattern IDENTITY_PATTERN=Settings.identityIdPattern();
    private final SecretKey key;
    private final Provider provider;
    private final int version;
    private final SigningDomain domain;
    public record Tag(int version,String digest){
        public Tag{
            if(version<1||digest==null||!digest.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("identity tag");
        }
    }
    public ClaimIdentity(int version,SecretKey key,Provider provider,SigningDomain domain){
        if(version<1||key==null||domain==null||!"HmacSHA256".equals(key.getAlgorithm()))throw new IllegalArgumentException("identity key");
        if(RuntimeMode.isProduction()||domain.isProduction()){
            if(!domain.isProduction()||provider==null||Security.getProvider(provider.getName())!=provider||
                com.elepay.ipn.kernel.ResponseSigningBackend.SOFTWARE_PROVIDERS.contains(provider.getName())||key.getEncoded()!=null)
                throw new IllegalArgumentException("registered nonexportable hardware MAC key required");
        }
        this.version=version;this.key=key;this.provider=provider;this.domain=domain;
    }
    public static String normalize(String raw){
        if(raw==null||raw.length()>128)throw new IllegalArgumentException("invalid national identity format");
        String s=Normalizer.normalize(raw,Normalizer.Form.NFKC).replaceAll("\\p{javaWhitespace}","").toUpperCase(Locale.ROOT);
        var m=IDENTITY_PATTERN.matcher(s);if(!m.matches())throw new IllegalArgumentException("invalid national identity format");
        if(Settings.TextKey.IDENTITY_ID_PATTERN.defaultValue().equals(IDENTITY_PATTERN.pattern())&&m.groupCount()==2){
            return "GHA-"+m.group(1)+"-"+m.group(2);
        }
        return s;
    }
    public Tag tag(String raw)throws GeneralSecurityException{
        var mac=provider==null?Mac.getInstance("HmacSHA256"):Mac.getInstance("HmacSHA256",provider);
        mac.init(key);
        byte[] input=(domain.statement("CLAIM-IDENTITY")+"\0"+version+"\0"+normalize(raw)).getBytes(StandardCharsets.US_ASCII);
        try{return new Tag(version,HexFormat.of().formatHex(mac.doFinal(input)));}
        finally{Arrays.fill(input,(byte)0);}
    }
}
