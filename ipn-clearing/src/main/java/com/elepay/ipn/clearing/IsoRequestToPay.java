package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.ClearingException;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;

/** Internal participant-scoped projection. Acceptance and settlement are distinct. */
public final class IsoRequestToPay {
    private final DataSource source;
    public record Request(UUID uetr,String payer,String creditor,String messageId,String paymentInfoId,
                          String endToEnd,BigDecimal amount,OffsetDateTime execution,OffsetDateTime expires,
                          String state,String reason){}
    public IsoRequestToPay(DataSource source){this.source=Objects.requireNonNull(source);}
    public Request find(String actor,UUID uetr)throws SQLException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(actor==null||!actor.matches("[A-Z0-9][A-Z0-9-]{0,31}")||uetr==null)throw new ClearingException("invalid_request");
        try(var c=source.getConnection();var p=c.prepareStatement("""
            SELECT r.uetr,r.payer,r.creditor,r.message_id,r.payment_info_id,r.end_to_end_id,r.amount,r.execution_at,r.expires_at,
              CASE WHEN t.state='SETTLED_FINAL' THEN 'PAID'
                   WHEN t.state='REJECTED' THEN 'PAYMENT_REJECTED'
                   WHEN t.id IS NOT NULL THEN 'PAYMENT_PENDING'
                   WHEN d.outcome='RJCT' THEN 'DECLINED'
                   WHEN r.expires_at<=clock_timestamp() THEN 'EXPIRED'
                   WHEN d.outcome='ACCP' THEN 'ACCEPTED'
                   ELSE 'PENDING' END AS state,d.reason
            FROM iso_rtp_requests r LEFT JOIN iso_rtp_decisions d USING(uetr)
            LEFT JOIN iso_rtp_payment_links l USING(uetr) LEFT JOIN transfers t ON t.id=l.transfer
            WHERE r.uetr=? AND (r.payer=? OR r.creditor=?)
            """)){
            p.setObject(1,uetr);p.setString(2,actor);p.setString(3,actor);
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("rtp_not_found");
                return new Request(r.getObject(1,UUID.class),r.getString(2),r.getString(3),r.getString(4),r.getString(5),
                    r.getString(6),r.getBigDecimal(7),r.getObject(8,OffsetDateTime.class),r.getObject(9,OffsetDateTime.class),
                    r.getString(10),r.getString(11));
            }
        }
    }
}
