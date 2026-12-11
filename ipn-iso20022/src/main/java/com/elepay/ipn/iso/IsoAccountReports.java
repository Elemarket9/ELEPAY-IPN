package com.elepay.ipn.iso;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ClearingException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;
import org.xml.sax.SAXException;

/** Read-side ISO reporting over participant-local committed event cursors.
 * Caller is an internal trusted service, not an externally authenticated endpoint. */
public final class IsoAccountReports {
    public static final String REPORT="camt.052.001.08", STATEMENT="camt.053.001.08";
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private final DataSource source;
    private final IsoProfile profile;
    private final int maxEntries;
    public record Document(String version,long after,long through,int entries,BigDecimal opening,
                           BigDecimal closing,BigDecimal available,byte[] xml,byte[] envelope){
        public Document{xml=xml.clone();envelope=envelope.clone();}
        @Override public byte[] xml(){return xml.clone();}
        @Override public byte[] envelope(){return envelope.clone();}
    }
    private record Position(BigDecimal opening,BigDecimal available,BigDecimal reserved,
                            OffsetDateTime openedAt,long head,OffsetDateTime now){}
    private record Entry(long sequence,UUID transfer,BigDecimal amount,boolean credit,OffsetDateTime bookedAt,
                         String msg,String end,String transaction,String returnId){}
    private record Totals(BigDecimal credit,BigDecimal debit,long credits,long debits){
        BigDecimal net(){return credit.subtract(debit);}
    }
    public IsoAccountReports(DataSource source,IsoProfile profile){
        this(source,profile,Settings.getInt(Settings.Key.REPORT_MAX_ENTRIES));
    }
    public IsoAccountReports(DataSource source,IsoProfile profile,int maxEntries){
        this.source=Objects.requireNonNull(source);this.profile=Objects.requireNonNull(profile);
        if(maxEntries<1||maxEntries>Settings.Key.REPORT_MAX_ENTRIES.max())
            throw new IllegalArgumentException("invalid report max entries");
        this.maxEntries=maxEntries;
    }
    public Document report(String actor,long after)throws SQLException,IOException,SAXException,ParserConfigurationException,XMLStreamException{
        return generate(actor,after,null,true);
    }
    public Document statement(String actor,long after,long through)throws SQLException,IOException,SAXException,ParserConfigurationException,XMLStreamException{
        return generate(actor,after,through,false);
    }
    private Document generate(String actor,long after,Long requested,boolean intraday)
            throws SQLException,IOException,SAXException,ParserConfigurationException,XMLStreamException{
        Settings.requireOperationalMode();
        if(actor==null||!MEMBER.matcher(actor).matches()||after<0||(requested!=null&&requested<after))
            throw new ClearingException("invalid_report_range");
        try(var c=source.getConnection()){
            try{
                c.setAutoCommit(true);
                try(var pr=c.prepareStatement("SELECT project_participant_events(?,NULL)")){
                    pr.setQueryTimeout(Settings.queryTimeoutSeconds());pr.setString(1,actor);
                    int moved;
                    do{try(var r=pr.executeQuery()){moved=r.next()?r.getInt(1):0;}}while(moved>0);
                }
            }catch(SQLException ex){
                if(!"25006".equals(ex.getSQLState())&&!"22023".equals(ex.getSQLState()))throw ex;
            }
            c.setReadOnly(true);c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            try{
                Settings.applyStatementTimeout(c,Settings.Key.DB_STATEMENT_TIMEOUT_MS);
                Position p=one(c,"""
                    SELECT p.opening,p.available,p.reserved,p.opened_at,
                           coalesce((SELECT max(e.sequence) FROM participant_event e WHERE e.recipient=p.participant),0) AS head,
                           clock_timestamp() AS snapshot_time
                    FROM positions p
                    WHERE p.participant=?
                    """,r->new Position(r.getBigDecimal(1),r.getBigDecimal(2),r.getBigDecimal(3),
                        r.getObject(4,OffsetDateTime.class),r.getLong(5),r.getObject(6,OffsetDateTime.class)),actor);
                if(p==null)throw new ClearingException("report_account_not_found");
                long through=intraday?p.head():requested;
                if(after>through||through>p.head())throw new ClearingException("invalid_report_range");
                verifySnapshot(c,actor,p);
                OffsetDateTime start=boundary(c,actor,after,p);
                OffsetDateTime end=intraday?p.now():boundary(c,actor,through,p);
                if(end.isBefore(start))throw new ClearingException("report_clock_inconsistent");
                BigDecimal opening=p.opening().add(netThrough(c,actor,after));
                BigDecimal closing=p.opening().add(netThrough(c,actor,through));
                List<Entry> rows=entries(c,actor,after,through,maxEntries);
                if(rows.size()>maxEntries)throw new ClearingException("report_range_too_large");
                Totals totals=totals(rows);
                if(opening.add(totals.net()).compareTo(closing)!=0)throw new ClearingException("report_ledger_mismatch");
                if(intraday&&closing.compareTo(p.available().add(p.reserved()))!=0)
                    throw new ClearingException("report_ledger_mismatch");
                // Never round internal four-decimal amounts into ISO minor-unit values.
                opening=exact(opening);closing=exact(closing);
                BigDecimal available=intraday?exact(p.available()):null;
                if(intraday)exact(p.reserved());
                byte[] xml=render(actor,after,through,intraday,p.now(),start,end,opening,closing,available,rows,totals);
                String version=intraday?REPORT:STATEMENT;
                byte[] bound=new IsoEnvelope(profile).outbound(actor,version,xml);
                c.commit();
                return new Document(version,after,through,rows.size(),opening,closing,available,xml,bound);
            }catch(SQLException|IOException|SAXException|ParserConfigurationException|XMLStreamException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }
    private static void verifySnapshot(Connection c,String actor,Position p)throws SQLException{
        // The independent journal and reservation totals must agree with positions.
        BigDecimal journalNet=one(c,"""
            SELECT coalesce(sum(CASE WHEN credit=? THEN amount ELSE -amount END),0)
            FROM journal WHERE debit=? OR credit=?
            """,r->r.getBigDecimal(1),actor,actor,actor);
        BigDecimal holds=one(c,"""
            SELECT coalesce((SELECT sum(amount) FROM transfers
                WHERE sender=? AND state IN ('AWAITING','PENDING_INQUIRY')),0)
              + coalesce((SELECT sum(amount) FROM claim_hold_accounting()
                WHERE sponsor=? AND open AND consistent IS TRUE),0)
            """,r->r.getBigDecimal(1),actor,actor);
        if(p.opening().add(journalNet).compareTo(p.available().add(p.reserved()))!=0||
                holds.compareTo(p.reserved())!=0)throw new ClearingException("report_ledger_mismatch");
        boolean bad=Boolean.TRUE.equals(one(c,"""
            SELECT (SELECT coalesce(max(sequence),0) FROM participant_event WHERE recipient=?)<>?
            OR EXISTS (
              SELECT 1 FROM journal j LEFT JOIN participant_event e ON e.recipient=? AND e.transfer=j.transfer
                AND e.kind='TRANSFER_SETTLED'
              WHERE (j.debit=? OR j.credit=?) AND
                (e.transfer IS NULL OR e.sender<>j.debit OR e.receiver<>j.credit OR e.amount<>j.amount)
            ) OR EXISTS (
              SELECT 1 FROM participant_event e LEFT JOIN journal j ON j.transfer=e.transfer
              WHERE e.recipient=? AND e.kind='TRANSFER_SETTLED' AND
                (j.transfer IS NULL OR e.sender<>j.debit OR e.receiver<>j.credit OR e.amount<>j.amount)
            )
            """,r->r.getBoolean(1),actor,p.head(),actor,actor,actor,actor));
        if(bad)throw new ClearingException("report_ledger_mismatch");
    }
    private static OffsetDateTime boundary(Connection c,String actor,long sequence,Position p)throws SQLException{
        OffsetDateTime result=sequence==0?p.openedAt():one(c,
            "SELECT emitted_at FROM participant_event WHERE recipient=? AND sequence=?",
            r->r.getObject(1,OffsetDateTime.class),actor,sequence);
        if(result==null)throw new ClearingException("report_boundary_unknown");
        return result;
    }
    private static BigDecimal netThrough(Connection c,String actor,long sequence)throws SQLException{
        return one(c,"""
            SELECT coalesce(sum(CASE WHEN j.credit=? THEN j.amount ELSE -j.amount END),0)
            FROM participant_event e JOIN journal j ON j.transfer=e.transfer
            WHERE e.recipient=? AND e.kind='TRANSFER_SETTLED' AND e.sequence<=?
            """,r->r.getBigDecimal(1),actor,actor,sequence);
    }
    private static List<Entry> entries(Connection c,String actor,long after,long through,int maxEntries)throws SQLException{
        try(var q=c.prepareStatement("""
            SELECT e.sequence,j.transfer,j.amount,j.credit,e.emitted_at,
                   f.original_message_id,f.end_to_end_id,f.transaction_id,
                   b.message_id AS return_message,b.return_id
            FROM participant_event e JOIN journal j ON j.transfer=e.transfer
            LEFT JOIN iso_transfer_reference f ON f.uetr=j.transfer
            LEFT JOIN iso_payment_returns b ON b.reverse_transfer=j.transfer
            WHERE e.recipient=? AND e.kind='TRANSFER_SETTLED' AND e.sequence>? AND e.sequence<=?
            ORDER BY e.sequence LIMIT ?
            """)){
            bind(q,actor,after,through,maxEntries+1);var rows=new ArrayList<Entry>();
            try(var r=q.executeQuery()){
                while(r.next()){
                    String returnId=r.getString("return_id");
                    rows.add(new Entry(r.getLong("sequence"),r.getObject("transfer",UUID.class),r.getBigDecimal("amount"),
                        actor.equals(r.getString("credit")),r.getObject("emitted_at",OffsetDateTime.class),
                        returnId==null?r.getString("original_message_id"):r.getString("return_message"),
                        r.getString("end_to_end_id"),r.getString("transaction_id"),returnId));
                }
            }
            return List.copyOf(rows);
        }
    }
    private static Totals totals(List<Entry> rows){
        BigDecimal credit=BigDecimal.ZERO,debit=BigDecimal.ZERO;long credits=0,debits=0;
        for(var e:rows){BigDecimal amount=exact(e.amount());if(e.credit()){credit=credit.add(amount);credits++;}
            else{debit=debit.add(amount);debits++;}}
        return new Totals(credit,debit,credits,debits);
    }
    private static BigDecimal exact(BigDecimal amount){
        try{return amount.setScale(Settings.currencyMinorUnits(),RoundingMode.UNNECESSARY);}
        catch(ArithmeticException e){throw new ClearingException("report_currency_precision");}
    }
    private static byte[] render(String actor,long after,long through,boolean intraday,OffsetDateTime now,
                                 OffsetDateTime start,OffsetDateTime end,BigDecimal opening,BigDecimal closing,
                                 BigDecimal available,List<Entry> rows,Totals totals)throws XMLStreamException{
        String version=intraday?REPORT:STATEMENT;
        String ns="urn:iso:std:iso:20022:tech:xsd:"+version;
        String id=(intraday?"R":"S")+UUID.randomUUID().toString().replace("-","");
        var out=new ByteArrayOutputStream();
        XMLStreamWriter w=XMLOutputFactory.newFactory().createXMLStreamWriter(out,"UTF-8");
        try{
            w.writeStartDocument("UTF-8","1.0");w.writeStartElement("","Document",ns);w.writeDefaultNamespace(ns);
            w.writeStartElement(intraday?"BkToCstmrAcctRpt":"BkToCstmrStmt");
            w.writeStartElement("GrpHdr");field(w,"MsgId",id);field(w,"CreDtTm",date(now));w.writeEndElement();
            w.writeStartElement(intraday?"Rpt":"Stmt");
            field(w,"Id",id);field(w,"CreDtTm",date(now));
            // No calendar period is claimed: boundaries are participant event sequences.
            w.writeStartElement("Acct");w.writeStartElement("Id");w.writeStartElement("Othr");
            field(w,"Id",actor);field(w,"Issr","IPN");w.writeEndElement();w.writeEndElement();
            field(w,"Ccy",Settings.settlementCurrency());field(w,"Nm","IPN prefund position");w.writeEndElement();
            balance(w,"OPBD",opening,start);
            balance(w,intraday?"ITBD":"CLBD",closing,end);
            if(intraday)balance(w,"ITAV",available,end);
            w.writeStartElement("TxsSummry");
            w.writeStartElement("TtlNtries");field(w,"NbOfNtries",Integer.toString(rows.size()));
            field(w,"Sum",exact(totals.credit().add(totals.debit())).toPlainString());
            w.writeStartElement("TtlNetNtry");field(w,"Amt",exact(totals.net().abs()).toPlainString());
            field(w,"CdtDbtInd",direction(totals.net()));w.writeEndElement();w.writeEndElement();
            summary(w,"TtlCdtNtries",totals.credits(),totals.credit());
            summary(w,"TtlDbtNtries",totals.debits(),totals.debit());w.writeEndElement();
            for(var e:rows)entry(w,e);
            field(w,intraday?"AddtlRptInf":"AddtlStmtInf","IPN participant event window ("+after+","+through+
                "]; booked entries only"+(intraday?"; reserved "+Settings.settlementCurrency()+" "+closing.subtract(available).toPlainString():""));
            w.writeEndElement();w.writeEndElement();w.writeEndElement();w.writeEndDocument();w.flush();
        }finally{w.close();}
        return out.toByteArray();
    }
    private static void balance(XMLStreamWriter w,String code,BigDecimal value,OffsetDateTime time)throws XMLStreamException{
        w.writeStartElement("Bal");w.writeStartElement("Tp");w.writeStartElement("CdOrPrtry");
        field(w,"Cd",code);w.writeEndElement();w.writeEndElement();amount(w,value.abs());
        field(w,"CdtDbtInd",direction(value));w.writeStartElement("Dt");field(w,"DtTm",date(time));
        w.writeEndElement();w.writeEndElement();
    }
    private static void entry(XMLStreamWriter w,Entry e)throws XMLStreamException{
        w.writeStartElement("Ntry");field(w,"NtryRef","E"+e.sequence());amount(w,e.amount());
        field(w,"CdtDbtInd",e.credit()?"CRDT":"DBIT");
        w.writeStartElement("Sts");field(w,"Cd","BOOK");w.writeEndElement();
        w.writeStartElement("BookgDt");field(w,"DtTm",date(e.bookedAt()));w.writeEndElement();
        String ref=e.transfer().toString().replace("-","");
        field(w,"AcctSvcrRef",ref);
        w.writeStartElement("BkTxCd");w.writeStartElement("Prtry");
        field(w,"Cd",e.returnId()==null?"IPN-TRANSFER":"IPN-RETURN");field(w,"Issr","IPN");
        w.writeEndElement();w.writeEndElement();
        w.writeStartElement("NtryDtls");w.writeStartElement("TxDtls");w.writeStartElement("Refs");
        if(e.msg()!=null)field(w,"MsgId",e.msg());
        field(w,"AcctSvcrRef",ref);
        if(e.end()!=null)field(w,"EndToEndId",e.end());
        if(e.transaction()!=null){field(w,"UETR",e.transfer().toString());field(w,"TxId",e.returnId()!=null?e.returnId():e.transaction());}
        else if(e.returnId()!=null)field(w,"TxId",e.returnId());
        w.writeEndElement();w.writeEndElement();w.writeEndElement();w.writeEndElement();
    }
    private static void summary(XMLStreamWriter w,String tag,long count,BigDecimal sum)throws XMLStreamException{
        w.writeStartElement(tag);field(w,"NbOfNtries",Long.toString(count));field(w,"Sum",exact(sum).toPlainString());w.writeEndElement();
    }
    private static String direction(BigDecimal n){return n.signum()<0?"DBIT":"CRDT";}
    private static String date(OffsetDateTime t){return t.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);}
    private static void amount(XMLStreamWriter w,BigDecimal value)throws XMLStreamException{
        w.writeStartElement("Amt");w.writeAttribute("Ccy",Settings.settlementCurrency());w.writeCharacters(exact(value).toPlainString());w.writeEndElement();
    }
    private static void field(XMLStreamWriter w,String name,String value)throws XMLStreamException{
        w.writeStartElement(name);w.writeCharacters(value);w.writeEndElement();
    }
    private static void bind(java.sql.PreparedStatement q,Object... args)throws SQLException{
        for(int i=0;i<args.length;i++)q.setObject(i+1,args[i]);
    }
    private static <T>T one(Connection c,String sql,Read<T> read,Object... args)throws SQLException{
        try(var q=c.prepareStatement(sql)){bind(q,args);try(var r=q.executeQuery()){
            if(!r.next())return null;T value=read.read(r);if(r.next())throw new SQLException("unexpected report row count");return value;}}
    }
    @FunctionalInterface private interface Read<T>{T read(ResultSet r)throws SQLException;}
}
