package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import javax.sql.DataSource;
import java.sql.SQLException;

/** Rolling-window gauges derived from durable receipts, not resettable process counters. */
public final class ClearingReceiptMetrics {
    private ClearingReceiptMetrics(){}
    public static String export(DataSource db,String actor)throws SQLException{
        int window=Settings.getInt(Settings.Key.CLEARING_METRICS_WINDOW_SECONDS);
        var b=new StringBuilder("# TYPE ipn_receipt_window_seconds gauge\nipn_receipt_window_seconds "+window+"\n");
        String[] names={"completed","failed","le_10ms","le_100ms","le_1s","le_3s","le_10s","latency_seconds_sum"};
        for(String name:names)b.append("# TYPE ipn_receipt_window_").append(name).append(" gauge\n");
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM clearing_receipt_metrics(?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setInt(2,window);
            try(var r=p.executeQuery()){
                while(r.next()){
                    String op=r.getString(1);
                    if(!java.util.Set.of("pacs.008","pacs.002","pacs.028","pacs.004").contains(op))throw new SQLException("unexpected operation");
                    for(int i=0;i<names.length;i++)b.append("ipn_receipt_window_").append(names[i])
                        .append("{operation=\"").append(op).append("\"} ").append(r.getBigDecimal(i+2).toPlainString()).append('\n');
                }
            }
        }
        return b.toString();
    }
}
