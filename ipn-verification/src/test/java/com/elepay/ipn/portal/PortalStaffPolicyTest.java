package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import static org.junit.jupiter.api.Assertions.*;

final class PortalStaffPolicyTest {
    @TempDir Path root;
    private static final String A="a".repeat(64),B="b".repeat(64);
    private static String entry(String fp,String name,String role){
        var b64=Base64.getEncoder();
        return fp+"="+name+"|600000|"+b64.encodeToString(new byte[32])+"|"+
            b64.encodeToString(new byte[32])+"|"+role+"|2035-01-01T00:00:00Z\n";
    }
    private static String entryWithPassword(String fp,String name,String password,String role,Instant validUntil)throws Exception{
        byte[] salt=new byte[32];
        Arrays.fill(salt,(byte)7);
        var spec=new PBEKeySpec(password.toCharArray(),salt,600_000,256);
        byte[] hash=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        var b64=Base64.getEncoder();
        return fp+"="+name+"|600000|"+b64.encodeToString(salt)+"|"+
            b64.encodeToString(hash)+"|"+role+"|"+validUntil+"\n";
    }
    private static String basic(String user,String password){
        return "Basic "+Base64.getEncoder().encodeToString((user+":"+password).getBytes(StandardCharsets.UTF_8));
    }
    private static final class MutableClock extends Clock{
        private Instant current;
        MutableClock(Instant initial){this.current=initial;}
        void advanceSeconds(long seconds){this.current=this.current.plusSeconds(seconds);}
        @Override public ZoneId getZone(){return ZoneOffset.UTC;}
        @Override public Clock withZone(ZoneId zone){return this;}
        @Override public Instant instant(){return current;}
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
    @Test void credentialCacheHitTtlExpiryAndValidUntilClamping()throws Exception{
        Instant t0=Instant.parse("2030-01-01T00:00:00Z");
        var clock=new MutableClock(t0);
        var cache=new PortalService.VerifiedCredentialCache(60,clock);
        Path path=file(entryWithPassword(A,"staff","secret-pass-1","liquidity",t0.plusSeconds(3600)));
        var policy=new PortalService.StaffPolicy(path,3,Duration.ofMinutes(5),cache);
        var staff=policy.load().get(A);
        String good=basic("staff","secret-pass-1");
        assertEquals(0,cache.size());
        assertTrue(staff.matches(good));
        assertEquals(1,cache.size());
        // Construct a Staff with a zeroed hash sharing the same cache/fingerprint/policyDigest:
        // a cache hit must bypass PBKDF2 and still return true.
        var bypassCheck=new PortalService.Staff(staff.user(),staff.salt(),new byte[32],staff.iterations(),
            staff.sections(),staff.scope(),staff.validUntil(),staff.throttle(),staff.fingerprint(),staff.policyDigest(),cache);
        clock.advanceSeconds(59);
        assertTrue(bypassCheck.matches(good));
        // At now == expiresAt (60s), cache entry expires and evicts itself.
        clock.advanceSeconds(1);
        assertFalse(bypassCheck.matches(good));
        assertEquals(0,cache.size());
        // validUntil clamping: TTL is 300s, but staff.validUntil is only 10s away.
        var clampedClock=new MutableClock(t0);
        var clampedCache=new PortalService.VerifiedCredentialCache(300,clampedClock);
        byte[] pd=new byte[32];Arrays.fill(pd,(byte)1);
        byte[] raw="staff:secret-pass-1".getBytes(StandardCharsets.UTF_8);
        byte[] digest=clampedCache.digest(A,pd,raw);
        clampedCache.put(A,pd,digest,t0.plusSeconds(10));
        clampedClock.advanceSeconds(9);
        assertTrue(clampedCache.isValid(A,pd,digest));
        clampedClock.advanceSeconds(1);
        assertFalse(clampedCache.isValid(A,pd,digest));
        assertEquals(0,clampedCache.size());
    }
    @Test void credentialCacheZeroTtlDisabledAndCrossCertificateIsolated()throws Exception{
        Instant t0=Instant.parse("2030-01-01T00:00:00Z");
        var clock=new MutableClock(t0);
        var disabled=new PortalService.VerifiedCredentialCache(0,clock);
        byte[] pd=new byte[32];Arrays.fill(pd,(byte)2);
        byte[] raw="staff:secret-pass-1".getBytes(StandardCharsets.UTF_8);
        byte[] dA=disabled.digest(A,pd,raw);
        disabled.put(A,pd,dA,t0.plusSeconds(600));
        assertEquals(0,disabled.size());
        assertFalse(disabled.isValid(A,pd,dA));
        // Cross-certificate isolation: same credential and policyDigest under cert A cannot match cert B.
        var cache=new PortalService.VerifiedCredentialCache(60,clock);
        byte[] digestA=cache.digest(A,pd,raw);
        byte[] digestB=cache.digest(B,pd,raw);
        assertFalse(Arrays.equals(digestA,digestB));
        cache.put(A,pd,digestA,t0.plusSeconds(600));
        assertTrue(cache.isValid(A,pd,digestA));
        assertFalse(cache.isValid(B,pd,digestA));
        assertFalse(cache.isValid(B,pd,digestB));
    }
    @Test void credentialCacheInvalidatedOnLockoutPolicyReloadAndMalformedPolicy()throws Exception{
        Instant t0=Instant.parse("2030-01-01T00:00:00Z");
        var clock=new MutableClock(t0);
        var cache=new PortalService.VerifiedCredentialCache(300,clock);
        String p1=entryWithPassword(A,"staff","secret-pass-1","liquidity",t0.plusSeconds(3600));
        Path path=file(p1);
        var policy=new PortalService.StaffPolicy(path,2,Duration.ofMinutes(5),cache);
        var staff=policy.load().get(A);
        String good=basic("staff","secret-pass-1");
        assertTrue(staff.matches(good));
        assertEquals(1,cache.size());
        // Lockout invalidates cached credential immediately.
        assertFalse(staff.matches(basic("staff","wrong-1")));
        assertFalse(staff.matches(basic("staff","wrong-2")));
        assertTrue(staff.throttle().blocked());
        assertEquals(0,cache.size());
        assertFalse(staff.matches(good));
        // Fresh policy without lockout: verify policy reload clears cache.
        var cache2=new PortalService.VerifiedCredentialCache(300,clock);
        var policy2=new PortalService.StaffPolicy(path,3,Duration.ofMinutes(5),cache2);
        assertTrue(policy2.load().get(A).matches(good));
        assertEquals(1,cache2.size());
        file(p1+entry(B,"other","events"));
        policy2.load();
        assertEquals(0,cache2.size());
        // Malformed policy load also clears cache.
        assertTrue(policy2.load().get(A).matches(good));
        assertEquals(1,cache2.size());
        file("malformed=entry");
        assertThrows(IllegalArgumentException.class,policy2::load);
        assertEquals(0,cache2.size());
    }
    @Test void credentialCacheBoundedEvictionAtMaxEntries()throws Exception{
        Instant t0=Instant.parse("2030-01-01T00:00:00Z");
        var clock=new MutableClock(t0);
        var cache=new PortalService.VerifiedCredentialCache(10_000,clock);
        byte[] pd=new byte[32];Arrays.fill(pd,(byte)9);
        byte[] raw="user:pass".getBytes(StandardCharsets.UTF_8);
        int max=PortalService.VerifiedCredentialCache.MAX_ENTRIES;
        String oldestFp=String.format(Locale.ROOT,"%064x",0);
        byte[] oldestDigest=cache.digest(oldestFp,pd,raw);
        for(int i=0;i<max;i++){
            String fp=String.format(Locale.ROOT,"%064x",i);
            byte[] d=cache.digest(fp,pd,raw);
            cache.put(fp,pd,d,t0.plusSeconds(100+i));
        }
        assertEquals(max,cache.size());
        assertTrue(cache.isValid(oldestFp,pd,oldestDigest));
        // Inserting entry MAX_ENTRIES+1 evicts the earliest-expiring entry (index 0) and keeps size bounded.
        String extraFp=String.format(Locale.ROOT,"%064x",max);
        byte[] extraDigest=cache.digest(extraFp,pd,raw);
        cache.put(extraFp,pd,extraDigest,t0.plusSeconds(100+max));
        assertEquals(max,cache.size());
        assertFalse(cache.isValid(oldestFp,pd,oldestDigest));
        assertTrue(cache.isValid(extraFp,pd,extraDigest));
    }
}
