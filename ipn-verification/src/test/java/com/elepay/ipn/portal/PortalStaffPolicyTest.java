package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

final class PortalStaffPolicyTest {
    @TempDir Path root;
    private static final String A="a".repeat(64),B="b".repeat(64);
    private static String entry(String fp,String name,String role){
        var b64=Base64.getEncoder();
        return fp+"="+name+"|600000|"+b64.encodeToString(new byte[32])+"|"+
            b64.encodeToString(new byte[32])+"|"+role+"|2035-01-01T00:00:00Z\n";
    }
    private Path file(String contents)throws Exception{
        Path path=root.resolve("staff.properties");
        Files.writeString(path,contents);
        Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"));return path;
    }
    @Test void policyGenerationAndRetainedLockout()throws Exception{
        Path path=file(entry(A,"operator","liquidity"));
        // Use the exact deployed policy permission, rather than a fake authentication fixture.
        var policy=new PortalService.StaffPolicy(path,2,Duration.ofMinutes(5));
        var first=policy.load().get(A);
        assertEquals(Instant.parse("2035-01-01T00:00:00Z"),first.validUntil());
        assertTrue(PortalService.scopeMatches(first.scope(),List.of(first.scope())));
        assertFalse(PortalService.scopeMatches(first.scope(),List.of()));
        assertFalse(PortalService.scopeMatches(first.scope(),List.of(first.scope(),first.scope())));
        first.throttle().record(false);first.throttle().record(false);
        file(entry(A,"operator","liquidity")+entry(B,"checker","events"));
        var changed=policy.load().get(A);
        assertNotEquals(first.scope(),changed.scope());
        assertFalse(PortalService.scopeMatches(changed.scope(),List.of(first.scope())));
        assertSame(first.throttle(),changed.throttle());assertTrue(changed.throttle().blocked());
        file("");assertTrue(policy.load().isEmpty());
    }
    @Test void invalidPolicyCannotReviveOldGeneration()throws Exception{
        String original=entry(A,"staff","liquidity");
        Path path=file(original);
        var policy=new PortalService.StaffPolicy(path,2,Duration.ofMinutes(5));
        var before=policy.load().get(A);
        before.throttle().record(false);before.throttle().record(false);
        file("invalid=policy");
        assertThrows(IllegalArgumentException.class,policy::load);
        file(original);
        var after=policy.load().get(A);
        assertNotEquals(before.scope(),after.scope());
        assertSame(before.throttle(),after.throttle());assertTrue(after.throttle().blocked());
    }
    @Test void rejectsDuplicateAndLegacyStaffPolicy()throws Exception{
        Path path=file(entry(A,"staff","liquidity"));
        var policy=new PortalService.StaffPolicy(path,2,Duration.ofMinutes(5));
        assertEquals(1,policy.load().size());
        file(entry(A,"staff","liquidity")+entry(A,"other","events"));
        assertThrows(IllegalArgumentException.class,policy::load);
        file(entry(A,"Staff","liquidity")+entry(B,"staff","events"));
        assertThrows(IllegalArgumentException.class,policy::load);
        file(entry(A,"staff","liquidity").replace("|2035-01-01T00:00:00Z",""));
        assertThrows(IllegalArgumentException.class,policy::load);
        file(entry(A,"staff","liquidity").replace("2035-01-01T00:00:00Z","2035-01-01T00:00:00.000Z"));
        assertThrows(IllegalArgumentException.class,policy::load);
    }
}
