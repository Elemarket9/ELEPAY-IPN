package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Properties;
import java.util.Set;

/**
 * Production scheme-authority CLI for issuing signed {@link KeyRevocationList} files using a hardware token.
 *
 *   revocation-production AUTHORITY_CONFIG ENTRIES_FILE OUTPUT_FILE
 *
 * ENTRIES_FILE contains one {@code PARTICIPANT|KEY_ID|REVOKED_AT_ISO8601} entry per non-blank line (# comments allowed).
 */
public final class ProductionRevocationTool {
    private ProductionRevocationTool() {}

    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=3)throw new IllegalArgumentException("Usage: revocation-production AUTHORITY_CONFIG ENTRIES_FILE OUTPUT_FILE");
        var domain=SigningDomain.current();
        var props=properties(Path.of(args[0]));
        String authorityKeyId=req(props,"authority.key.id");
        var anchor=TrustAnchor.load(authorityKeyId,Path.of(req(props,"anchor.pq.spki")),Path.of(req(props,"anchor.ec.spki")));
        var signer=hardwareSigner(props);
        var entries=parseEntries(readText(Path.of(args[1]),ProtocolLimits.MAX_MESSAGE_BYTES));
        var crl=KeyRevocationList.issue(entries,Instant.now(),authorityKeyId,signer,domain);
        if(!crl.signedBy(anchor,domain))throw new GeneralSecurityException("revocation list failed self-verification");
        writeNew(Path.of(args[2]),crl.encode(domain)+"\n");
    }

    static java.util.List<KeyRevocationList.Entry> parseEntries(String text){
        var list=new ArrayList<KeyRevocationList.Entry>();
        for(String raw:text.split("\r?\n")){
            String line=raw.strip();
            if(line.isEmpty()||line.startsWith("#"))continue;
            String[] f=line.split("\\|",-1);
            if(f.length!=3)throw new IllegalArgumentException("invalid revocation line");
            list.add(new KeyRevocationList.Entry(f[0],f[1],Instant.parse(f[2])));
        }
        return list;
    }

    private static Properties properties(Path path)throws IOException{
        SecretFiles.requirePrivate(path);
        var p=new Properties();
        p.load(new StringReader(readText(path,16384)));
        return p;
    }
    private static String req(Properties p,String key){
        String v=p.getProperty(key);
        if(v==null||v.isBlank())throw new IllegalArgumentException("missing config property "+key);
        return v.strip();
    }
    private static ResponseSigningBackend hardwareSigner(Properties p)throws Exception{
        var signer=ResponseSigningBackend.provider(req(p,"signer.provider"),req(p,"signer.keystore.type"),
            SecretFiles.readChars(Path.of(req(p,"signer.pin.file"))),req(p,"signer.pq.alias"),req(p,"signer.ec.alias"));
        if(!signer.tokenBacked())throw new GeneralSecurityException("hardware signer required");
        return signer;
    }
    private static String readText(Path path,int max)throws IOException{
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(max+1);
            if(bytes.length>max)throw new IOException("oversized file "+path.getFileName());
            return new String(bytes,StandardCharsets.US_ASCII);
        }
    }
    private static void writeNew(Path path,String value)throws IOException{
        try(var c=FileChannel.open(path,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--")))){
            c.write(ByteBuffer.wrap(value.getBytes(StandardCharsets.US_ASCII)));
            c.force(true);
        }
    }
}
