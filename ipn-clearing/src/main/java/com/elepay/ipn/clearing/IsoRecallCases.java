package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Settings;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/** Participant-scoped internal retrieval; payment state is not a case resolution. */
public final class IsoRecallCases {
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private static final String FIELDS="""
        SELECT c.original_uetr,c.requester,c.recipient,c.assignment_id,c.cancellation_id,c.reason,
               c.kind,c.original_state,c.opened_at,t.state AS current_state,
               coalesce(s.outcome,'OPEN') AS case_outcome,s.reason AS resolution_reason
        FROM iso_recall_cases c JOIN transfers t ON t.id=c.original_uetr
        LEFT JOIN LATERAL (SELECT outcome,reason FROM iso_recall_resolutions WHERE original_uetr=c.original_uetr ORDER BY sequence DESC LIMIT 1) s ON true
        """;
    private final DataSource source;
    public record Recall(UUID originalUetr,String requester,String recipient,String assignmentId,String cancellationId,
                         String reason,String kind,String originalState,OffsetDateTime openedAt,String currentPaymentState,String caseOutcome,String resolutionReason) {}
    public IsoRecallCases(DataSource source){this.source=Objects.requireNonNull(source);}
    public Recall find(String actor,UUID uetr)throws SQLException{
        requireActor(actor);
        if(uetr==null)throw new ClearingException("invalid_request");
        try(var c=source.getConnection();var p=c.prepareStatement(FIELDS+
                " WHERE c.original_uetr=? AND (c.requester=? OR c.recipient=?)")){
            p.setObject(1,uetr);p.setString(2,actor);p.setString(3,actor);
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("recall_not_found");
                return read(r);
            }
        }
    }
    /** Snapshot page, not a reliable event cursor. Re-scan for concurrent inserts. */
    public List<Recall> received(String actor,UUID after,int limit)throws SQLException{
        requireActor(actor);
        if(limit<1||limit>Settings.getInt(Settings.Key.EVENT_PAGE_LIMIT))throw new ClearingException("invalid_recall_limit");
        String filter=after==null?"":" AND c.original_uetr>?";
        try(var c=source.getConnection();var p=c.prepareStatement(FIELDS+
                " WHERE c.recipient=?"+filter+" ORDER BY c.original_uetr LIMIT ?")){
            p.setString(1,actor);
            if(after!=null)p.setObject(2,after);
            p.setInt(after==null?2:3,limit);
            var result=new ArrayList<Recall>();
            try(var r=p.executeQuery()){while(r.next())result.add(read(r));}
            return List.copyOf(result);
        }
    }
    private static void requireActor(String actor){
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(actor==null||!MEMBER.matcher(actor).matches())throw new ClearingException("invalid_participant");
    }
    private static Recall read(ResultSet r)throws SQLException{
        return new Recall(r.getObject("original_uetr",UUID.class),r.getString("requester"),r.getString("recipient"),
                r.getString("assignment_id"),r.getString("cancellation_id"),r.getString("reason"),r.getString("kind"),
                r.getString("original_state"),r.getObject("opened_at",OffsetDateTime.class),r.getString("current_state"),r.getString("case_outcome"),r.getString("resolution_reason"));
    }
}
