package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.*;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Restricted disclosure of the existing lifecycle report, one case and participant only. */
public final class ParticipantLifecyclePublication {
    private ParticipantLifecyclePublication(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=5)throw new IllegalArgumentException("CASE_UUID PARTICIPANT NAMED_DB_LOGIN GOVERNANCE_ROLE PRIVATE_SIGNER_CONFIG");
        String ref=args[0],participant=args[1],login=args[2],role=args[3];
        if(!UUID.fromString(ref).toString().equals(ref)||!participant.matches("[A-Za-z0-9_-]{1,64}")||
            !login.equals(System.getenv("IPN_GOVERNANCE_DB_USER"))||!Set.of("ipn_maker","ipn_checker","ipn_emergency").contains(role))
            throw new IllegalArgumentException("publication scope or login");
        String state;Instant observed;
        try(var c=Database.dataSource("IPN_GOVERNANCE_DB").getConnection()){
            c.setReadOnly(true);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);GovernanceConnector.identity(c,login,role);
            observed=Instant.now();
            var matches=Governance.lifecycle(c).stream().filter(row->participant.equals(row.participant())).toList();
            if(matches.size()!=1)throw new IllegalStateException("no unique lifecycle record; no observation issued");
            state=matches.getFirst().state();
            if(state==null||!state.matches("[A-Z][A-Z0-9_]{0,63}"))throw new IllegalStateException("unrecognized lifecycle state");
            c.commit();
        }
        var writer=EvidencePublication.writer("participant-lifecycle",Path.of(args[4]));
        if(!writer.output().getFileName().toString().equals(ref+".lifecycle"))throw new IllegalArgumentException("case-specific output filename required");
        writer.publish(ref+"\n"+participant+"\n"+state+"\n",observed);
        System.out.println("Signed participant lifecycle observation written; not credential activation evidence.");
    }
}
