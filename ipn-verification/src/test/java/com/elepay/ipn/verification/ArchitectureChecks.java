package com.elepay.ipn.verification;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Module boundary guard. The compiler enforces whatever the module build files declare; this check makes
 * sure the build files declare only the dependencies docs/ARCHITECTURE.md allows. Widening a boundary
 * (for example letting the gateway or the authority reach the ledger) must change this table in review.
 */
public final class ArchitectureChecks {
    private static final Map<String,Set<String>> ALLOWED=Map.ofEntries(
        Map.entry("ipn-kernel",Set.of()),
        Map.entry("ipn-iso20022",Set.of("ipn-kernel")),
        Map.entry("ipn-ledger",Set.of("ipn-kernel")),
        Map.entry("ipn-clearing",Set.of("ipn-kernel","ipn-iso20022","ipn-ledger")),
        Map.entry("ipn-proof",Set.of("ipn-kernel","ipn-iso20022")),
        Map.entry("ipn-portal",Set.of("ipn-kernel","ipn-iso20022","ipn-proof")),
        Map.entry("ipn-claims",Set.of("ipn-kernel","ipn-proof")),
        Map.entry("ipn-witness",Set.of("ipn-kernel","ipn-iso20022","ipn-proof","ipn-claims")),
        Map.entry("ipn-gateway",Set.of("ipn-kernel","ipn-iso20022","ipn-proof")),
        Map.entry("ipn-authority",Set.of("ipn-kernel","ipn-iso20022","ipn-proof")),
        Map.entry("ipn-finality",Set.of("ipn-kernel")),
        Map.entry("ipn-monitoring",Set.of("ipn-kernel")),
        Map.entry("ipn-operations",Set.of("ipn-kernel","ipn-ledger")),
        Map.entry("ipn-schema",Set.of())
    );
    /** Modules that may not see the ledger, even transitively: the components a compromise of must not move money. */
    private static final Set<String> NO_LEDGER=Set.of("ipn-gateway","ipn-authority","ipn-finality","ipn-monitoring","ipn-iso20022","ipn-kernel","ipn-proof","ipn-portal","ipn-witness","ipn-claims");
    private static final Pattern DEP=Pattern.compile("<groupId>com\\.elepay\\.ipn</groupId>\\s*<artifactId>(ipn-[a-z0-9-]+)</artifactId>");

    public static void main(String[] args)throws Exception{
        Path root=Path.of(args.length>0?args[0]:".");
        var parent=Files.readString(root.resolve("pom.xml"));
        var declared=new TreeSet<String>();
        var m=Pattern.compile("<module>(ipn-[a-z0-9-]+)</module>").matcher(parent);
        while(m.find())declared.add(m.group(1));
        var expected=new TreeSet<>(ALLOWED.keySet());expected.add("ipn-app");expected.add("ipn-verification");
        check(declared.equals(expected),"module list "+declared+" differs from the architecture table "+expected);
        for(var entry:ALLOWED.entrySet()){
            var pom=Files.readString(root.resolve(entry.getKey()).resolve("pom.xml"));
            pom=pom.substring(pom.indexOf("<dependencies>")<0?0:pom.indexOf("<dependencies>"));
            var deps=new TreeSet<String>();var d=DEP.matcher(pom);while(d.find())deps.add(d.group(1));
            check(entry.getValue().containsAll(deps),entry.getKey()+" depends on "+deps+"; allowed "+entry.getValue());
        }
        for(var module:NO_LEDGER)check(!reaches(module,"ipn-ledger"),module+" can reach ipn-ledger");
        System.out.println("PASS: module boundaries match docs/ARCHITECTURE.md; gateway, authority, finality, monitoring, the bank-side proof verifier and the witness cannot reach the ledger");
    }
    private static boolean reaches(String from,String target){
        for(var next:ALLOWED.getOrDefault(from,Set.of()))if(next.equals(target)||reaches(next,target))return true;
        return false;
    }
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
