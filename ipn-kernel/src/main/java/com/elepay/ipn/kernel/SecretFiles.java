package com.elepay.ipn.kernel;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;

/** Read mounted development credentials without placing PINs in command lines or environment values. */
public final class SecretFiles {
    private SecretFiles(){}
    public static void requirePrivate(Path file)throws IOException{
        if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))throw new IOException("regular credential file required");
        var permissions=Files.getPosixFilePermissions(file,LinkOption.NOFOLLOW_LINKS);
        if(!permissions.contains(PosixFilePermission.OWNER_READ)||permissions.stream()
            .anyMatch(p->p!=PosixFilePermission.OWNER_READ&&p!=PosixFilePermission.OWNER_WRITE))
            throw new IOException("owner-only credential permissions required");
    }
    public static char[] readChars(Path file)throws IOException{
        requirePrivate(file);
        byte[] bytes;
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){bytes=in.readNBytes(4097);}
        CharBuffer decoded=null;
        try{
            if(bytes.length==0||bytes.length>4096)throw new IOException("invalid credential length");
            decoded=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            int length=decoded.remaining();
            if(length==0)throw new IOException("empty credential");
            char[] result=new char[length];decoded.get(result);
            for(char ch:result)if(ch==0||ch=='\r'||ch=='\n'){
                Arrays.fill(result,'\0');throw new IOException("invalid credential character");
            }
            return result;
        }finally{
            Arrays.fill(bytes,(byte)0);
            if(decoded!=null&&decoded.hasArray())Arrays.fill(decoded.array(),'\0');
        }
    }
}
