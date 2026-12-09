package com.elepay.ipn.verification;

import com.elepay.ipn.portal.OnboardingCases;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

final class OnboardingCasesTest {
    @TempDir Path directory;
    @Test void durableIdempotentIntakeAndConflict()throws Exception{
        Files.setPosixFilePermissions(directory,PosixFilePermissions.fromString("rwx------"));
        String ref=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString();
        var now=Instant.parse("2026-01-01T00:00:00Z");
        String command="submit|"+ref+"|BANK-A|BANK|REG/1";
        String first=OnboardingCases.handle(directory,command,scope,now);
        assertTrue(first.contains("INTAKE_RECORDED"));
        assertEquals(first,OnboardingCases.handle(directory,command,scope,now.plusSeconds(1)));
        assertEquals(first,OnboardingCases.handle(directory,"lookup|"+ref,scope,now.plusSeconds(2)));
        assertThrows(IllegalArgumentException.class,()->OnboardingCases.handle(directory,command.replace("REG/1","REG/2"),scope,now));
        assertThrows(IllegalArgumentException.class,()->OnboardingCases.handle(directory,"lookup|../escape",scope,now));
        assertThrows(IllegalArgumentException.class,()->OnboardingCases.handle(directory,"approve|"+ref,scope,now));
        assertEquals(first,OnboardingCases.handle(directory,"lookup|"+ref,scope,now));
        String link=UUID.randomUUID().toString();
        Files.createSymbolicLink(directory.resolve(link+".case"),directory.resolve(ref+".case"));
        assertThrows(Exception.class,()->OnboardingCases.handle(directory,"lookup|"+link,scope,now));
    }
    @Test void concurrentConflictingSubmissionsHaveOneWinner()throws Exception{
        Files.setPosixFilePermissions(directory,PosixFilePermissions.fromString("rwx------"));
        String ref=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString();
        var now=Instant.parse("2026-01-01T00:00:00Z");
        var start=new CountDownLatch(1);
        try(var executor=Executors.newFixedThreadPool(2)){
            Callable<Boolean> a=()->attempt(start,"submit|"+ref+"|BANK-A|BANK|REG/1",scope,now);
            Callable<Boolean> b=()->attempt(start,"submit|"+ref+"|BANK-B|BANK|REG/2",scope,now);
            var x=executor.submit(a);var y=executor.submit(b);start.countDown();
            assertNotEquals(x.get(),y.get());
        }
        String receipt=OnboardingCases.handle(directory,"lookup|"+ref,scope,now);
        assertTrue(receipt.contains("BANK-A")||receipt.contains("BANK-B"));
        try(var files=Files.list(directory)){assertEquals(1,files.count());}
    }
    private boolean attempt(CountDownLatch start,String command,String scope,Instant now)throws Exception{
        start.await();
        try{OnboardingCases.handle(directory,command,scope,now);return true;}
        catch(IllegalArgumentException conflict){return false;}
    }
}
