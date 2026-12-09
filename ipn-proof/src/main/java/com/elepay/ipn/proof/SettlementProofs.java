package com.elepay.ipn.proof;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Switch side: assembles the settlement proof of a settled credit for its sender or receiver, from the exact
 * admitted messages. Nothing it returns needs to be trusted: the bank re-verifies every part.
 */
public final class SettlementProofs {
    private SettlementProofs() {}

    /** The proof, or null when the transfer is not a settled credit of this participant (or lacks an attestation). */
    public static SettlementProof load(Connection c,String actor,UUID transfer)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM settlement_proof_material(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());
            p.setString(1,actor);p.setObject(2,transfer);
            try(var r=p.executeQuery()){
                if(!r.next())return null;
                String iAtt=r.getString("i_attestation"),aAtt=r.getString("a_attestation");
                if(iAtt==null||aAtt==null)return null;
                var hex=HexFormat.of();
                var instruction=new SettlementProof.Signed(r.getString("sender"),r.getString("i_key_id"),r.getString("i_operation"),
                    r.getObject("i_request",UUID.class),r.getString("i_signed"),r.getBytes("i_body"),r.getBytes("i_pq"),r.getBytes("i_ec"),
                    r.getBytes("i_ml_dsa"),r.getBytes("i_ecdsa"),iAtt);
                var acceptance=new SettlementProof.Signed(r.getString("receiver"),r.getString("a_key_id"),r.getString("a_operation"),
                    r.getObject("a_request",UUID.class),r.getString("a_signed"),r.getBytes("a_body"),r.getBytes("a_pq"),r.getBytes("a_ec"),
                    r.getBytes("a_ml_dsa"),r.getBytes("a_ecdsa"),aAtt);
                return new SettlementProof(transfer,r.getString("sender"),r.getString("receiver"),r.getBigDecimal("amount"),
                    r.getInt("journal_shard"),r.getLong("journal_seq"),hex.formatHex(r.getBytes("journal_prev")),hex.formatHex(r.getBytes("journal_hash")),
                    instruction,acceptance);
            }
        }
    }
}
