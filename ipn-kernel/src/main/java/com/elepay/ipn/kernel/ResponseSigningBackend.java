package com.elepay.ipn.kernel;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.io.IOException;
import java.util.Arrays;

/** Explicit provider selection. No software fallback when a token is unavailable. */
public interface ResponseSigningBackend {
    default boolean tokenBacked(){return false;}
    byte[] signPq(byte[] input)throws GeneralSecurityException;
    byte[] signEc(byte[] input)throws GeneralSecurityException;

    static ResponseSigningBackend software(PrivateKey pq,PrivateKey ec){
        if(RuntimeMode.isProduction())throw new IllegalStateException("software signing forbidden in production");
        return keys(pq,ec,null);
    }
    private static ResponseSigningBackend keys(PrivateKey pq,PrivateKey ec,Provider provider){
        java.util.Objects.requireNonNull(pq);java.util.Objects.requireNonNull(ec);
        return new ResponseSigningBackend(){
            @Override public boolean tokenBacked(){return provider!=null;}
            public byte[] signPq(byte[] input)throws GeneralSecurityException{return sign("ML-DSA-65",pq,provider,input);}
            public byte[] signEc(byte[] input)throws GeneralSecurityException{return sign("SHA256withECDSA",ec,provider,input);}
        };
    }
    private static byte[] sign(String algorithm,PrivateKey key,Provider provider,byte[] input)throws GeneralSecurityException{
        Signature s=provider==null?Signature.getInstance(algorithm):Signature.getInstance(algorithm,provider);
        s.initSign(key);s.update(input);return s.sign();
    }
    static ResponseSigningBackend token(Path config,char[] pin,String pqAlias,String ecAlias)throws Exception{
        Provider provider;KeyStore store;
        try{
            if(RuntimeMode.isProduction())SecretFiles.requirePrivate(config);
            if(pqAlias.equals(ecAlias))throw new IllegalArgumentException("distinct key aliases required");
            Provider base=Security.getProvider("SunPKCS11");
            if(base==null)throw new GeneralSecurityException("PKCS11 unavailable");
            provider=base.configure(config.toString());
            store=KeyStore.getInstance("PKCS11",provider);store.load(null,pin);
        }finally{Arrays.fill(pin,'\0');}
        return tokenKeys(store,provider,pqAlias,ecAlias);
    }

    /**
     * A signing provider the deployment has registered in the JVM's security configuration, such as an HSM vendor's
     * own JCA provider. Needed because the JDK's SunPKCS11 bridge does not support ML-DSA: an HSM that holds ML-DSA-65
     * keys is reached through its vendor's provider instead. The provider is chosen by its registered name only (never
     * loaded from a class name in the environment); keys must stay in the device, and both keys must sign a probe that
     * verifies against their certificates before the backend is used.
     */
    static ResponseSigningBackend provider(String providerName,String keyStoreType,char[] pin,String pqAlias,String ecAlias)throws Exception{
        Provider provider;KeyStore store;
        try{
            if(providerName==null||providerName.isBlank()||SOFTWARE_PROVIDERS.contains(providerName))
                throw new GeneralSecurityException("a registered hardware or signer provider is required, not "+providerName);
            if(pqAlias.equals(ecAlias))throw new IllegalArgumentException("distinct key aliases required");
            provider=Security.getProvider(providerName);
            if(provider==null)throw new GeneralSecurityException("signing provider "+providerName+" is not registered in the JVM security configuration");
            store=KeyStore.getInstance(keyStoreType,provider);store.load(null,pin);
        }finally{Arrays.fill(pin,'\0');}
        return tokenKeys(store,provider,pqAlias,ecAlias);
    }
    /** JDK software providers can never satisfy the provider backend. */
    java.util.Set<String> SOFTWARE_PROVIDERS=java.util.Set.of("SUN","SunRsaSign","SunEC","SunJSSE","SunJCE","SunJGSS","SunSASL",
        "XMLDSig","SunPCSC","JdkLDAP","JdkSASL","SunPKCS11","BC","BCFIPS","BCPQC");

    private static ResponseSigningBackend tokenKeys(KeyStore store,Provider provider,String pqAlias,String ecAlias)throws GeneralSecurityException{
        Key pq=store.getKey(pqAlias,null),ec=store.getKey(ecAlias,null);
        if(!(pq instanceof PrivateKey p)||!(ec instanceof PrivateKey e)||p.getEncoded()!=null||e.getEncoded()!=null)
            throw new GeneralSecurityException("nonexportable token keys required");
        var backend=keys(p,e,provider);
        selfTest(backend,store.getCertificate(pqAlias),store.getCertificate(ecAlias));
        return backend;
    }
    /** Both keys must produce signatures that the JDK's own verifiers accept under the stored certificates. */
    static void selfTest(ResponseSigningBackend backend,java.security.cert.Certificate pqCert,java.security.cert.Certificate ecCert)throws GeneralSecurityException{
        if(pqCert==null||ecCert==null)throw new GeneralSecurityException("token keys need certificates for the signing self-test");
        byte[] probe=("ELEPAY-IPN-SIGNER-SELF-TEST\n"+java.util.UUID.randomUUID()).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        var pqv=Signature.getInstance("ML-DSA-65");pqv.initVerify(pqCert.getPublicKey());pqv.update(probe);
        var ecv=Signature.getInstance("SHA256withECDSA");ecv.initVerify(ecCert.getPublicKey());ecv.update(probe);
        if(!pqv.verify(backend.signPq(probe))||!ecv.verify(backend.signEc(probe)))
            throw new GeneralSecurityException("token keys failed the ML-DSA-65 and ECDSA signing self-test");
    }
    static PrivateKey developmentFile(Path path,String algorithm)throws IOException,GeneralSecurityException{
        if(RuntimeMode.isProduction())throw new IllegalStateException("development key files forbidden in production");
        SecretFiles.requirePrivate(path);
        byte[] raw;
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){raw=in.readNBytes(8193);}
        try{
            if(raw.length==0||raw.length>8192)throw new IOException("invalid secret length");
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(raw));
        }finally{Arrays.fill(raw,(byte)0);}
    }
}
