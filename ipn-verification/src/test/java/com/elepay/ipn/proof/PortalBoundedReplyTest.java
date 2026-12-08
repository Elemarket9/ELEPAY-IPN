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
    @Test void smallResponseCompletes()throws Exception{
        var subscriber=PortalService.boundedPortalReply();var subscription=new Subscription();
        subscriber.onSubscribe(subscription);
        subscriber.onNext(List.of(ByteBuffer.wrap(new byte[]{1,2})));
        subscriber.onComplete();
        assertArrayEquals(new byte[]{1,2},subscriber.getBody().toCompletableFuture().get());
        assertFalse(subscription.cancelled);
    }
    @Test void oversizedResponseCancelsAndFails()throws Exception{
        var subscriber=PortalService.boundedPortalReply();var subscription=new Subscription();
        subscriber.onSubscribe(subscription);
        subscriber.onNext(List.of(ByteBuffer.allocate(2*1024*1024),ByteBuffer.wrap(new byte[]{1})));
        assertTrue(subscription.cancelled);
        assertThrows(ExecutionException.class,()->subscriber.getBody().toCompletableFuture().get());
    }
}
