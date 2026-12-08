package com.elepay.ipn.proof;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PortalBoundedReplyTest {
    private static final class Subscription implements Flow.Subscription{
        boolean cancelled;
        public void request(long n){}
        public void cancel(){cancelled=true;}
    }
    @Test void responseDeadlineCancelsIncompleteFuture()throws Exception{
        var pending=new CompletableFuture<java.net.http.HttpResponse<byte[]>>();
        assertThrows(java.net.http.HttpTimeoutException.class,()->ParticipantClient.awaitResponse(pending,java.time.Duration.ofMillis(1)));
        assertTrue(pending.isCancelled());
    }
    @Test void responseIoFailureRemainsFailure(){
        var cause=new java.io.IOException("transport failure");
        var failed=CompletableFuture.<java.net.http.HttpResponse<byte[]>>failedFuture(cause);
        assertSame(cause,assertThrows(java.io.IOException.class,()->ParticipantClient.awaitResponse(failed,java.time.Duration.ofSeconds(1))));
    }
    @Test void smallResponseCompletes()throws Exception{
        var subscriber=ParticipantClient.boundedReply();var subscription=new Subscription();
        subscriber.onSubscribe(subscription);
        subscriber.onNext(List.of(ByteBuffer.wrap(new byte[]{1,2})));
        subscriber.onComplete();
        assertArrayEquals(new byte[]{1,2},subscriber.getBody().toCompletableFuture().get());
        assertFalse(subscription.cancelled);
    }
    @Test void oversizedResponseCancelsAndFails()throws Exception{
        var subscriber=ParticipantClient.boundedReply();var subscription=new Subscription();
        subscriber.onSubscribe(subscription);
        subscriber.onNext(List.of(ByteBuffer.allocate(2*1024*1024),ByteBuffer.wrap(new byte[]{1})));
        assertTrue(subscription.cancelled);
        assertThrows(ExecutionException.class,()->subscriber.getBody().toCompletableFuture().get());
    }
}
