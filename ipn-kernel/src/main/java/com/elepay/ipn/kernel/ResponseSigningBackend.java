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
import java.nio.file.attribute.PosixFilePermission;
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
            if(pqAlias.equals(ecAlias))throw new IllegalArgumentException("distinct key aliases required");
            Provider base=Security.getProvider("SunPKCS11");
            if(base==null)throw new GeneralSecurityException("PKCS11 unavailable");
            provider=base.configure(config.toString());
            store=KeyStore.getInstance("PKCS11",provider);store.load(null,pin);
        }finally{Arrays.fill(pin,'\0');}
        Key pq=store.getKey(pqAlias,null),ec=store.getKey(ecAlias,null);
        if(!(pq instanceof PrivateKey p)||!(ec instanceof PrivateKey e)||p.getEncoded()!=null||e.getEncoded()!=null)
            throw new GeneralSecurityException("nonexportable token keys required");
        return keys(p,e,provider);
    }
    static PrivateKey developmentFile(Path path,String algorithm)throws IOException,GeneralSecurityException{
        if(RuntimeMode.isProduction())throw new IllegalStateException("development key files forbidden in production");
        if(!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS))throw new IOException("regular secret file required");
        var perms=Files.getPosixFilePermissions(path,LinkOption.NOFOLLOW_LINKS);
        if(perms.stream().anyMatch(p->p!=PosixFilePermission.OWNER_READ&&p!=PosixFilePermission.OWNER_WRITE))
            throw new IOException("private secret file permissions required");
        byte[] raw;
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){raw=in.readNBytes(8193);}
        try{
            if(raw.length==0||raw.length>8192)throw new IOException("invalid secret length");
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(raw));
        }finally{Arrays.fill(raw,(byte)0);}
    }
}
