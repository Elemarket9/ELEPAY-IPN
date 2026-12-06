package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import static com.elepay.ipn.InteropCanonical.Element.*;
import static com.elepay.ipn.InteropContract.Transform.*;

/** TEST-ONLY synthetic bilateral contracts. These layouts, MTIs, private fields and code tables are invented
 * fixtures for exercising the engine; they are NOT an ISO edition layout, a GhIPSS profile or any bank's
 * specification, and they live only in test sources. */
final class InteropFixtures {
    static final String SOURCE="TEST FIXTURE ONLY - synthetic, not a normative specification";
    static final String INST_X="11111111111", INST_Z="33333333333", INST_SWITCH="99999999999";
    private InteropFixtures(){}

    record Def(int de,Iso8583Codec.Kind kind,Iso8583Codec.Length length,int size){}
    record Spec(String id,InteropContract.Edition edition,List<Def> defs,List<InteropContract.Binding> bindings,
                List<InteropContract.MessageMapping> messages,List<InteropContract.Code> codes,Map<String,String> institutions){}

    static Def n(int de,int size){return new Def(de,Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,size);}
    static Def a(int de,int size){return new Def(de,Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.FIXED,size);}
    static Def lln(int de,int size){return new Def(de,Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.LLVAR,size);}
    static Def lll(int de,int size){return new Def(de,Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLLVAR,size);}
    static InteropContract.Binding b(int de,InteropCanonical.Element e,InteropContract.Transform t,boolean essential){
        return new InteropContract.Binding(de,0,null,e,t,essential,SOURCE);
    }
    static InteropContract.Binding slice(int de,int off,int len,InteropCanonical.Element e,InteropContract.Transform t){
        return new InteropContract.Binding(de,off,len,e,t,false,SOURCE);
    }
    static InteropContract.MessageMapping m(String mti,InteropCanonical.Kind k,String iso,boolean outbound,Integer... required){
        return new InteropContract.MessageMapping(mti,"*",k,iso,Set.of(required),outbound,SOURCE);
    }
    static InteropContract.Code action(String wire,String status,String reason){
        return new InteropContract.Code(InteropContract.CodeDomain.ACTION,wire,status,reason,SOURCE);
    }
    static InteropContract.Code reason(String wire,String iso){
        return new InteropContract.Code(InteropContract.CodeDomain.REASON,wire,"*",iso,SOURCE);
    }

    /** Synthetic four-position-MTI contract (version digit 1) used for X and Z. */
    static Spec legacy(String id){
        var defs=List.of(n(4,12),n(7,10),n(11,6),lln(32,11),a(37,12),n(39,3),a(41,8),n(49,3),n(90,20),n(25,4),
            lln(100,11),lll(102,28),lll(103,28),lll(116,140),lll(117,140),lll(118,140));
        var bindings=new ArrayList<>(List.of(b(4,AMOUNT,AMOUNT_MINOR,true),b(7,CREATED_AT,TIMESTAMP_DE7_UTC,false),b(11,STAN,TEXT,false),
            b(32,DEBTOR_AGENT,INSTITUTION,true),b(37,RRN,TEXT,false),b(39,STATUS,ACTION_CODE,true),b(41,OPAQUE,PRESERVE,false),
            b(49,CURRENCY,CURRENCY_NUMERIC,true),b(25,REASON,REASON_CODE,true),b(100,CREDITOR_AGENT,INSTITUTION,true),
            b(102,DEBTOR_ACCOUNT,TEXT,true),b(103,CREDITOR_ACCOUNT,TEXT,true),b(116,DEBTOR_NAME,TEXT,true),
            b(117,CREDITOR_NAME,TEXT,true),b(118,REMITTANCE,TEXT,true),
            slice(90,0,4,OPAQUE,PRESERVE),slice(90,4,6,ORIGINAL_STAN,TEXT),slice(90,10,10,ORIGINAL_CREATED_AT,TIMESTAMP_DE7_UTC)));
        var messages=List.of(
            m("1200",InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,true,4,7,11,32,49,100,102,103,116,117),
            m("1201",InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,false,4,7,11,32,49,100,102,103,116,117),
            m("1210",InteropCanonical.Kind.FINANCIAL_RESPONSE,IsoProfile.STATUS,true,7,11,39),
            m("1230",InteropCanonical.Kind.STATUS_REPORT,IsoProfile.STATUS,true,7,11,39),
            m("1420",InteropCanonical.Kind.REVERSAL,IsoProfile.CANCELLATION,true,7,11,25,90),
            m("1220",InteropCanonical.Kind.RETURN,IsoProfile.RETURN,true,4,7,11,25,49,90),
            m("1600",InteropCanonical.Kind.INQUIRY,IsoProfile.INQUIRY,true,7,11,90));
        var codes=List.of(action("000","ACSP","*"),action("116","RJCT","AM04"),action("114","RJCT","AC01"),
            reason("4000","DUPL"),reason("1001","AC04"));
        return new Spec(id,InteropContract.Edition.ISO8583_1993,defs,bindings,messages,codes,Map.of(INST_X,"BANK-X",INST_Z,"BANK-Z"));
    }
    static InteropContract contract(Spec s){
        var fields=new HashMap<Integer,Iso8583Codec.Field>();var sources=new HashMap<Integer,String>();
        for(Def d:s.defs()){fields.put(d.de(),new Iso8583Codec.Field(d.kind(),d.length(),d.size()));sources.put(d.de(),SOURCE);}
        return new InteropContract(s.id(),s.edition(),Iso8583Codec.Bitmap.BINARY,4096,"Africa/Accra",120,INST_SWITCH,6,SOURCE,
            fields,sources,s.bindings(),s.messages(),s.codes(),s.institutions(),List.of(new InteropContract.Currency("GHS","936",2)));
    }
    static void provision(Connection c,Spec s,String... participants)throws SQLException{
        exec(c,"INSERT INTO interop_contracts(id,edition,bitmap,max_bytes,local_zone,clock_skew_seconds,switch_institution,stan_width,specification) VALUES(?,?,'BINARY',4096,'Africa/Accra',120,?,6,?)",
            s.id(),s.edition().name(),INST_SWITCH,SOURCE);
        for(Def d:s.defs())exec(c,"INSERT INTO interop_field_definitions VALUES(?,?,?,?,?,?)",s.id(),d.de(),d.kind().name(),d.length().name(),d.size(),SOURCE);
        for(var b:s.bindings())exec(c,"INSERT INTO interop_field_bindings VALUES(?,?,?,?,?,?,?,?)",s.id(),b.de(),b.offset(),b.length(),
            b.element().name(),b.transform().name(),b.essential(),b.source());
        for(var m:s.messages())try(var p=c.prepareStatement("INSERT INTO interop_message_mappings VALUES(?,?,?,?,?,?,?,?)")){
            p.setString(1,s.id());p.setString(2,m.mti());p.setString(3,m.processingCode());p.setString(4,m.kind().name());p.setString(5,m.isoMessage());
            p.setArray(6,c.createArrayOf("integer",m.required().toArray()));p.setBoolean(7,m.outbound());p.setString(8,m.source());p.executeUpdate();
        }
        for(var k:s.codes())exec(c,"INSERT INTO interop_code_mappings VALUES(?,?,?,?,?,?)",s.id(),k.domain().name(),k.wire(),k.status(),k.reason(),k.source());
        for(var e:s.institutions().entrySet())exec(c,"INSERT INTO interop_institutions VALUES(?,?,?)",s.id(),e.getKey(),e.getValue());
        exec(c,"INSERT INTO interop_currencies VALUES(?,'GHS','936',2)",s.id());
        for(String p:participants)exec(c,"INSERT INTO interop_participant_contracts VALUES(?,?)",p,s.id());
    }
    private static void exec(Connection c,String sql,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);p.executeUpdate();}
    }

    static String de7(Instant t){return DateTimeFormatter.ofPattern("MMddHHmmss").withZone(ZoneOffset.UTC).format(t);}
    /** A synthetic 1200 credit from X to Z. */
    static TreeMap<Integer,byte[]> credit(String amountMinor12,Instant at,String stan,String rrn,String toInst){
        var f=new TreeMap<Integer,byte[]>();
        f.put(4,ascii(amountMinor12));f.put(7,ascii(de7(at)));f.put(11,ascii(stan));f.put(32,ascii(INST_X));f.put(37,ascii(rrn));
        f.put(41,ascii("TERM0001"));f.put(49,ascii("936"));f.put(100,ascii(toInst));f.put(102,ascii("ACCT-X-0001"));f.put(103,ascii("ACCT-Z-0002"));
        f.put(116,ascii("Ama Mensah"));f.put(117,ascii("Kofi Boateng"));f.put(118,ascii("Invoice 2026-118"));
        return f;
    }
    static byte[] ascii(String s){return s.getBytes(StandardCharsets.US_ASCII);}
}
