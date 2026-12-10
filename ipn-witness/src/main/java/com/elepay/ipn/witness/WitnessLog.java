package com.elepay.ipn.witness;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The witness's own record, kept on the witness's host, never in IPN's database. One line per change of what it
 * has verified or what it is alarming about; each line carries the SHA-256 of the line before it, so an edit to
 * the file is detected when the witness next starts. Ship it to append-only storage as well.
 */
public final class WitnessLog {
    private static final Pattern LINE=Pattern.compile(
        "\\{\"at\":\"([^\"]+)\",\"sequence\":(\\d+),\"head\":\"([0-9a-f]{64})\",\"fundings\":(\\d+),\"fundingsDigest\":\"([0-9a-f]{64})\",\"alarms\":(\\d+),(?:\"shards\":\"([0-9a-f:;]*)\",)?\"previous\":\"([0-9a-f]{64})\"\\}");
    private final Path file;
    private String last;
    private Witness.Checkpoint lastCheckpoint;
    private int lastAlarms=-1;

    /** Opens the log and checks its chain; refuses to start on a log that was edited. */
    public WitnessLog(Path file)throws IOException{
        this.file=file;
        String previous="0".repeat(64);
        if(Files.exists(file)){
            List<String> lines=Files.readAllLines(file,StandardCharsets.UTF_8);
            for(int i=0;i<lines.size();i++){
                var m=LINE.matcher(lines.get(i));
                if(!m.matches()||!m.group(8).equals(previous))throw new IOException("witness log line "+(i+1)+" was altered or is out of order");
                try{lastCheckpoint=new Witness.Checkpoint(Long.parseLong(m.group(2)),m.group(3),Integer.parseInt(m.group(4)),m.group(5),m.group(7)==null?"":m.group(7));}
                catch(IllegalArgumentException e){throw new IOException("witness log line "+(i+1)+" was altered",e);}
                lastAlarms=Integer.parseInt(m.group(6));
                previous=sha256(lines.get(i));
            }
        }
        last=previous;
    }

    public Witness.Checkpoint lastCheckpoint(){return lastCheckpoint;}

    /** Appends a line when the verified position or the number of alarms changed. */
    public void record(Witness.Checkpoint c,int alarms)throws IOException{
        if(c.equals(lastCheckpoint)&&alarms==lastAlarms)return;
        String line="{\"at\":\""+Instant.now()+"\",\"sequence\":"+c.sequence()+",\"head\":\""+c.head()+"\",\"fundings\":"+c.fundings()
            +",\"fundingsDigest\":\""+c.fundingsDigest()+"\",\"alarms\":"+alarms
            +(c.shards().isEmpty()?"":",\"shards\":\""+c.shards()+"\"")+",\"previous\":\""+last+"\"}";
        boolean created=!Files.exists(file);
        Files.writeString(file,line+"\n",StandardCharsets.UTF_8,StandardOpenOption.CREATE,StandardOpenOption.APPEND,StandardOpenOption.SYNC);
        if(created){
            try{Files.setPosixFilePermissions(file,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));}
            catch(UnsupportedOperationException ignored){}
        }
        last=sha256(line);lastCheckpoint=c;lastAlarms=alarms;
    }

    private static String sha256(String s){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));}
        catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
}
