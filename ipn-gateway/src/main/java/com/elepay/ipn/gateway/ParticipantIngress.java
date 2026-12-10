package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.HybridVerifier;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/** Development-only, loopback mTLS admission listener; one instance per participant.
 * The private framed protocol is not the approved external bank wire contract.
 * No settlement calls or live-mode bootstrap are exposed. */
public final class ParticipantIngress implements AutoCloseable {
    private static final Pattern ACTOR=ParticipantProtocol.ID;
    private final String participant;
    private final ParticipantAuthenticator authenticator;
    private final SSLServerSocket listener;
    private final ThreadPoolExecutor workers;
    private final Thread acceptor;
    private final AtomicBoolean closed=new AtomicBoolean();
    private final Set<SSLSocket> connections=ConcurrentHashMap.newKeySet();
    private final int perSecond;
    private long window=System.nanoTime();
    private int used;
    private int failures;
    private long circuitUntil;

    public ParticipantIngress(SSLContext context,String participant,ParticipantAuthenticator authenticator,
                              int port,int concurrency,int queue,int perSecond) throws IOException {
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(participant==null || !ACTOR.matcher(participant).matches()
                || concurrency<Settings.Key.GATEWAY_WORKERS.min() || concurrency>Settings.Key.GATEWAY_WORKERS.max()
                || queue<Settings.Key.GATEWAY_QUEUE.min() || queue>Settings.Key.GATEWAY_QUEUE.max()
                || perSecond<Settings.Key.GATEWAY_REQUESTS_PER_SECOND.min() || perSecond>Settings.Key.GATEWAY_REQUESTS_PER_SECOND.max())
            throw new IllegalArgumentException("invalid ingress configuration");
        this.participant=participant;this.authenticator=Objects.requireNonNull(authenticator);
        this.perSecond=perSecond;
        listener=(SSLServerSocket)Objects.requireNonNull(context).getServerSocketFactory().createServerSocket();
        try {
            listener.setEnabledProtocols(new String[]{"TLSv1.3"});
            listener.setNeedClientAuth(true);
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(),port),queue);
        } catch(IOException | RuntimeException e) { listener.close();throw e; }
        workers=new ThreadPoolExecutor(concurrency,concurrency,0,TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(queue),Thread.ofPlatform().name("ipn-"+participant+"-worker-",0).factory(),
                new ThreadPoolExecutor.AbortPolicy());
        acceptor=Thread.ofPlatform().name("ipn-"+participant+"-accept").start(this::accept);
    }
    public int port(){return listener.getLocalPort();}

    private void accept(){
        while(!closed.get()){
            try {
                SSLSocket socket=(SSLSocket)listener.accept();
                connections.add(socket);
                if(closed.get() || !allowConnection()){discard(socket);continue;}
                try {workers.execute(()->serve(socket));}
                catch(RejectedExecutionException e){discard(socket);}
            } catch(IOException e){if(!closed.get())close();return;}
        }
    }

    // Local per-listener connection quota and independent database-failure circuit.
    private synchronized boolean allowConnection(){
        long now=System.nanoTime();
        if(circuitUntil!=0 && now-circuitUntil<0)return false;
        if(now-window>=TimeUnit.SECONDS.toNanos(1)){window=now;used=0;}
        if(used>=perSecond)return false;
        used++;return true;
    }
    private synchronized void failed(){
        if(++failures>=Settings.get(Settings.Key.CIRCUIT_FAILURES)){circuitUntil=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(Settings.get(Settings.Key.CIRCUIT_OPEN_MS));failures=0;}
    }
    private synchronized void succeeded(){failures=0;}

    /** Whole-connection deadline. setSoTimeout bounds each read only, so a client trickling one byte at a time
     * could otherwise hold a worker indefinitely. */
    public static long connectionDeadlineMs(){return Settings.get(Settings.Key.INGRESS_CONNECTION_DEADLINE_MS);}
    private static final java.util.concurrent.ScheduledExecutorService DEADLINES=
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().name("ipn-ingress-deadline").factory());

    private void serve(SSLSocket socket){
        var deadline=DEADLINES.schedule(()->{try{socket.close();}catch(IOException ignored){/* closed */}},
            connectionDeadlineMs(),TimeUnit.MILLISECONDS);
        try(socket){
            socket.setSoTimeout(Settings.getInt(Settings.Key.INGRESS_READ_TIMEOUT_MS));
            socket.startHandshake();
            var peer=(X509Certificate)socket.getSession().getPeerCertificates()[0];
            peer.checkValidity();
            if(!identityMatches(peer,participant))return;
            var in=new DataInputStream(socket.getInputStream());
            var out=new DataOutputStream(socket.getOutputStream());
            // Single request per connection. Fixed lengths before allocation.
            String actor=boundedText(in,32),key=boundedText(in,64),op=boundedText(in,64);
            UUID request=new UUID(in.readLong(),in.readLong());
            Instant time=Instant.ofEpochSecond(in.readLong(),in.readInt());
            byte[] body=boundedBytes(in,1,ProtocolLimits.MAX_MESSAGE_BYTES);
            byte[] pq=boundedBytes(in,ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES,ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES),ec=boundedBytes(in,ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES,ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES);
            var msg=new HybridVerifier.Message(actor,key,op,request,time,body);
            boolean accepted=authenticator.authenticate(participant,peer,msg,pq,ec);
            succeeded();
            out.writeByte(accepted?1:0);out.flush();
        } catch(SQLException e){failed();}
          catch(IOException | java.security.cert.CertificateException | IllegalArgumentException
                | java.time.DateTimeException | ArithmeticException e){/* fail closed */}
        finally{deadline.cancel(false);connections.remove(socket);}
    }

    static boolean identityMatches(X509Certificate peer,String participant)
            throws java.security.cert.CertificateParsingException {
        List<String> eku=peer.getExtendedKeyUsage();
        if(eku==null || !eku.contains("1.3.6.1.5.5.7.3.2"))return false;
        var names=peer.getSubjectAlternativeNames();
        if(names==null)return false;
        String prefix=Settings.participantCertUrnPrefix();
        int matching=0;
        for(var name:names){
            if(name.size()<2 || !Integer.valueOf(6).equals(name.get(0)))continue;
            if(!(name.get(1) instanceof String value))continue;
            if(value.startsWith(prefix)){
                if(!value.equals(prefix+participant))return false;
                matching++;
            }
        }
        return matching==1;
    }

    private static String boundedText(DataInputStream in,int max)throws IOException{
        byte[] bytes=boundedBytes(in,1,max);
        for(byte b:bytes)if(b<33 || b>126)throw new IOException("invalid header");
        return new String(bytes,java.nio.charset.StandardCharsets.US_ASCII);
    }
    private static byte[] boundedBytes(DataInputStream in,int min,int max)throws IOException{
        int size=in.readInt();if(size<min || size>max)throw new IOException("invalid length");
        byte[] b=new byte[size];in.readFully(b);return b;
    }
    private void discard(SSLSocket socket){
        connections.remove(socket);try{socket.close();}catch(IOException ignored){/* closed */}
    }
    @Override public void close(){
        if(!closed.compareAndSet(false,true))return;
        try{listener.close();}catch(IOException ignored){/* closed */}
        connections.forEach(this::discard);workers.shutdownNow();
        if(Thread.currentThread()!=acceptor){
            long drainSeconds=Settings.get(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS);
            try{acceptor.join(TimeUnit.SECONDS.toMillis(drainSeconds));workers.awaitTermination(drainSeconds,TimeUnit.SECONDS);}
            catch(InterruptedException e){Thread.currentThread().interrupt();}
        }
    }
}
