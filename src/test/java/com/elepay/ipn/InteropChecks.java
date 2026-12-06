package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import static com.elepay.ipn.InteropCanonical.Element.*;
import static com.elepay.ipn.InteropFixtures.*;

/** Pure translation-engine checks: contract and edition rules, exactness, loss detection, XSD-validated output. */
public final class InteropChecks {
    private final IsoProfile profile;
    private final InteropContract k=contract(legacy("TEST-LEGACY"));
    private InteropChecks()throws Exception{profile=new IsoProfile();}
    public static void main(String[] args)throws Exception{new InteropChecks().run();}

    private void run()throws Exception{
        contractRules();
        decodeRules();
        creditTranslation();
        encodeExactness();
        isoSourceRules();
        edition2023();
        fuzz();
        System.out.println("PASS: interoperability translation engine checks");
    }

    private void contractRules(){
        var s=legacy("C1");
        expect("interop_contract_source_reference_required",()->new InteropContract.Binding(4,0,null,AMOUNT,InteropContract.Transform.AMOUNT_MINOR,true," "));
        // Every composite position must be bound: drop one slice of DE90.
        var gap=new ArrayList<>(s.bindings());gap.removeIf(b->b.de()==90&&b.offset()==4);
        expect("interop_contract_slice_coverage",()->contract(new Spec("C2",s.edition(),s.defs(),gap,s.messages(),s.codes(),s.institutions())));
        var twice=new ArrayList<>(s.bindings());twice.add(b(118,DEBTOR_NAME,InteropContract.Transform.TEXT,true));twice.removeIf(b->b.de()==118&&b.element()==REMITTANCE);
        expect("interop_contract_element_bound_twice",()->contract(new Spec("C3",s.edition(),s.defs(),twice,s.messages(),s.codes(),s.institutions())));
        var noCurrency=new ArrayList<>(s.bindings());noCurrency.removeIf(b->b.de()==49);
        var noCurrencyDefs=new ArrayList<>(s.defs());noCurrencyDefs.removeIf(d->d.de()==49);
        var msgs=s.messages().stream().map(m->new InteropContract.MessageMapping(m.mti(),m.processingCode(),m.kind(),m.isoMessage(),
            Set.copyOf(m.required().stream().filter(x->x!=49).toList()),m.outbound(),m.source())).toList();
        expect("interop_contract_amount_requires_currency",()->contract(new Spec("C4",s.edition(),noCurrencyDefs,noCurrency,msgs,s.codes(),s.institutions())));
        var dupOut=new ArrayList<>(s.messages());dupOut.add(m("1202",InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,true,4));
        expect("interop_contract_message_mapping_duplicate",()->contract(new Spec("C5",s.edition(),s.defs(),s.bindings(),dupOut,s.codes(),s.institutions())));
        var wrongEdition=new ArrayList<>(s.messages());wrongEdition.add(m("0200",InteropCanonical.Kind.INQUIRY,IsoProfile.INQUIRY,false,7));
        expect("interop_mti_edition",()->contract(new Spec("C6",s.edition(),s.defs(),s.bindings(),wrongEdition,s.codes(),s.institutions())));
        expect("interop_contract_message_mapping",()->m("1200",InteropCanonical.Kind.RETURN,IsoProfile.CREDIT,true,4));
        var binDefs=new ArrayList<>(s.defs());binDefs.removeIf(d->d.de()==41);
        binDefs.add(new Def(41,Iso8583Codec.Kind.BINARY,Iso8583Codec.Length.FIXED,8));
        var binText=new ArrayList<>(s.bindings());binText.removeIf(b->b.de()==41);binText.add(b(41,RRN,InteropContract.Transform.TEXT,false));binText.removeIf(b->b.de()==37);
        var binDefs2=new ArrayList<>(binDefs);binDefs2.removeIf(d->d.de()==37);
        expect("interop_contract_binary_requires_preserve",()->contract(new Spec("C7",s.edition(),binDefs2,binText,s.messages(),s.codes(),s.institutions())));
        check(k.digest().equals(contract(legacy("TEST-LEGACY")).digest()),"stable contract digest");
        check(!k.digest().equals(contract(legacy("TEST-LEGACY-2")).digest()),"digest binds contract identity");
        System.out.println("PASS: contract provenance, slice coverage, single binding, currency dependency, outbound uniqueness, edition MTI and binary rules");
    }

    private void decodeRules(){
        Instant now=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        byte[] ok=wire("1200",credit("000000001025",now,"000123","RRN000000001",INST_Z));
        var d=Iso8583Translator.decode(k,ok,now);
        var c=d.canonical();
        check(c.kind()==InteropCanonical.Kind.FINANCIAL_REQUEST,"kind");
        check("10.25".equals(c.get(AMOUNT))&&"GHS".equals(c.get(CURRENCY)),"exact minor units");
        check("BANK-X".equals(c.get(DEBTOR_AGENT))&&"BANK-Z".equals(c.get(CREDITOR_AGENT)),"institution mapping");
        check(now.toString().equals(c.get(CREATED_AT)),"DE7 UTC with year from signed time");
        check(c.preserved().containsKey("DE41"),"opaque field preserved verbatim");
        var unknownDe=credit("000000001025",now,"000124","RRN000000002",INST_Z);
        var codec=new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,Map.of(4,new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,12),
            7,new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,10),60,new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLVAR,10)),4096);
        expect("iso8583_unsupported_data_element",()->Iso8583Translator.decode(k,codec.encode(new Iso8583Codec.Message("1200",Map.of(4,ascii("000000001025"),7,ascii(de7(now)),60,ascii("X")))),now));
        var missing=new TreeMap<>(unknownDe);missing.remove(102);
        expect("interop_missing_mandatory_field",()->Iso8583Translator.decode(k,wire("1200",missing),now));
        var usd=new TreeMap<>(unknownDe);usd.put(49,ascii("840"));
        expect("interop_currency_unmapped",()->Iso8583Translator.decode(k,wire("1200",usd),now));
        var foreign=new TreeMap<>(unknownDe);foreign.put(100,ascii("44444444444"));
        expect("interop_institution_unmapped",()->Iso8583Translator.decode(k,wire("1200",foreign),now));
        var zero=new TreeMap<>(unknownDe);zero.put(4,ascii("000000000000"));
        expect("interop_element_invalid_amount",()->Iso8583Translator.decode(k,wire("1200",zero),now));
        expect("interop_timestamp_out_of_window",()->Iso8583Translator.decode(k,ok,now.plusSeconds(600)));
        expect("interop_message_unmapped",()->Iso8583Translator.decode(k,wire("1100",unknownDe),now));
        // A response may echo an old request DE7; the window is explicit and bounded.
        var resp=new TreeMap<Integer,byte[]>();resp.put(7,ascii(de7(now.minus(Duration.ofHours(5)))));resp.put(11,ascii("000123"));resp.put(39,ascii("000"));
        expect("interop_timestamp_out_of_window",()->Iso8583Translator.decode(k,wire("1210",resp),now));
        var r=Iso8583Translator.decode(k,wire("1210",resp),now,Duration.ofDays(30)).canonical();
        check("ACSP".equals(r.get(STATUS))&&!r.has(REASON),"action code mapped");
        resp.put(39,ascii("116"));
        var rj=Iso8583Translator.decode(k,wire("1210",resp),now,Duration.ofDays(30)).canonical();
        check("RJCT".equals(rj.get(STATUS))&&"AM04".equals(rj.get(REASON)),"rejection reason mapped");
        resp.put(39,ascii("999"));
        expect("interop_action_code_unmapped",()->Iso8583Translator.decode(k,wire("1210",resp),now,Duration.ofDays(30)));
        // Year boundary: signed 1 Jan 00:00:30 UTC, DE7 31 Dec 23:59:50 belongs to the previous year.
        Instant newYear=Instant.parse("2027-01-01T00:00:30Z");
        check(Iso8583Translator.de7("1231235950",newYear,120,null).equals(Instant.parse("2026-12-31T23:59:50Z")),"DE7 year rollover");
        expect("interop_timestamp_invalid",()->Iso8583Translator.de7("0230120000",newYear,120,null));
        System.out.println("PASS: unmapped and mandatory fields, currency/institution/action tables, zero amount, DE7 window, echo window and year rollover");
    }

    private void creditTranslation()throws Exception{
        Instant now=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var c=Iso8583Translator.decode(k,wire("1200",credit("000000001025",now,"000200","RRN000000200",INST_Z)),now).canonical();
        var p=c.copyWithout(Set.of());
        p.put(MESSAGE_ID,"IPNTESTMSG1");p.put(TRANSACTION_ID,"IPTTESTTX1");p.put(UETR,UUID.randomUUID().toString());p.put(END_TO_END_ID,"NOTPROVIDED");
        var built=Iso20022Translator.build(profile,p,IsoProfile.CREDIT,"BANK-X","BANK-Z");
        String xml=new String(built.xml(),StandardCharsets.UTF_8);
        check(xml.contains("<Ustrd>Invoice 2026-118</Ustrd>")&&xml.contains("<Nm>Ama Mensah</Nm>")&&xml.contains(">10.25<"),"names, remittance and exact amount carried");
        var parsed=(IsoProfile.Credit)profile.parse("pacs.008","BANK-X",now,built.xml());
        check(parsed.amount().compareTo(new java.math.BigDecimal("10.25"))==0&&"BANK-Z".equals(parsed.receiver()),"translated credit passes the business profile");
        check(p.preserved().containsKey("source.STAN")&&p.preserved().containsKey("source.RRN")&&p.preserved().containsKey("DE41"),
            "8583 identifiers absent from pacs.008 retained as evidence");
        // Reverse direction: every essential element survives 8583 -> 20022 -> 8583.
        var back=Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,built.xml());
        for(var e:List.of(AMOUNT,CURRENCY,DEBTOR_AGENT,CREDITOR_AGENT,DEBTOR_NAME,CREDITOR_NAME,DEBTOR_ACCOUNT,CREDITOR_ACCOUNT,REMITTANCE))
            check(c.get(e).equals(back.get(e)),"round trip "+e);
        back.put(STAN,c.get(STAN));back.put(RRN,c.get(RRN));
        var enc=Iso8583Translator.encode(k,back,k.outbound(InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT),now);
        var again=Iso8583Translator.decode(k,enc.bytes(),now).canonical();
        for(var e:List.of(AMOUNT,CURRENCY,DEBTOR_AGENT,CREDITOR_AGENT,DEBTOR_NAME,CREDITOR_NAME,DEBTOR_ACCOUNT,CREDITOR_ACCOUNT,REMITTANCE,STAN,RRN,CREATED_AT))
            check(c.get(e).equals(again.get(e)),"8583 round trip "+e);
        check(back.preserved().containsKey("source.MESSAGE_ID")&&back.preserved().containsKey("source.UETR"),"ISO 20022 identifiers retained as evidence");
        System.out.println("PASS: 8583 credit -> XSD-valid pacs.008 accepted by profile -> 8583 with all essential values, identifiers preserved");
    }

    private void encodeExactness()throws Exception{
        Instant now=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var base=Iso8583Translator.decode(k,wire("1200",credit("000000001025",now,"000300","RRN000000300",INST_Z)),now).canonical();
        var mapping=k.outbound(InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT);
        var longName=base.copyWithout(Set.of(DEBTOR_ACCOUNT));longName.put(DEBTOR_ACCOUNT,"A".repeat(29),true);
        expect("interop_unrepresentable_debtor_account",()->Iso8583Translator.encode(k,longName,mapping,now));
        var unicode=base.copyWithout(Set.of(DEBTOR_NAME));unicode.put(DEBTOR_NAME,"Ama Mensah É",true);
        expect("interop_unrepresentable_debtor_name",()->Iso8583Translator.encode(k,unicode,mapping,now));
        var precise=base.copyWithout(Set.of(AMOUNT));precise.put(AMOUNT,"10.255",true);
        expect("interop_unrepresentable_amount",()->Iso8583Translator.encode(k,precise,mapping,now));
        var huge=base.copyWithout(Set.of(AMOUNT));huge.put(AMOUNT,"10000000000.00",true);
        expect("interop_unrepresentable_amount",()->Iso8583Translator.encode(k,huge,mapping,now));
        var shortRrn=base.copyWithout(Set.of(RRN));shortRrn.put(RRN,"SHORT");
        var enc=Iso8583Translator.encode(k,shortRrn,mapping,now);
        check(enc.message().field(37)==null&&shortRrn.preserved().containsKey("source.RRN"),"no padding: non-essential short fixed value preserved, not padded");
        var essentialRrn=new ArrayList<>(legacy("E").bindings());essentialRrn.removeIf(b->b.de()==37);essentialRrn.add(b(37,RRN,InteropContract.Transform.TEXT,true));
        var s=legacy("E");var ek=contract(new Spec("E",s.edition(),s.defs(),essentialRrn,s.messages(),s.codes(),s.institutions()));
        var shortRrn2=base.copyWithout(Set.of(RRN));shortRrn2.put(RRN,"SHORT");
        expect("interop_unrepresentable_rrn",()->Iso8583Translator.encode(ek,shortRrn2,mapping,now));
        expect("interop_transmission_time_invalid",()->Iso8583Translator.encode(k,base.copyWithout(Set.of()),mapping,now.plusMillis(5)));
        var noName=base.copyWithout(Set.of(DEBTOR_NAME));
        expect("interop_missing_mandatory_field",()->Iso8583Translator.encode(k,noName,mapping,now));
        var noRef=new InteropCanonical(InteropCanonical.Kind.INQUIRY);noRef.put(CREATED_AT,now.toString());
        expect("interop_missing_mandatory_field",()->Iso8583Translator.encode(k,noRef,k.outbound(InteropCanonical.Kind.INQUIRY,IsoProfile.INQUIRY),now));
        System.out.println("PASS: no truncation, no Unicode substitution, no rounding, overflow refusal, no padding, mandatory and reference enforcement");
    }

    private void isoSourceRules()throws Exception{
        Instant now=Instant.now();
        String day=now.atZone(java.time.ZoneId.of("Africa/Accra")).toLocalDate().toString();
        String agent="<FinInstnId><ClrSysMmbId><MmbId>%s</MmbId></ClrSysMmbId></FinInstnId>";
        String xml="<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf><GrpHdr><MsgId>M1</MsgId><CreDtTm>"+now+"</CreDtTm><NbOfTxs>1</NbOfTxs>"
            +"<IntrBkSttlmDt>"+day+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf><InstgAgt>"+agent.formatted("BANK-Y")+"</InstgAgt><InstdAgt>"+agent.formatted("BANK-Z")+"</InstdAgt></GrpHdr>"
            +"<CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId><TxId>T1</TxId><UETR>"+UUID.randomUUID()+"</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">5.10</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr>"
            +"<Dbtr><Nm>A &amp; B Ltd</Nm></Dbtr><DbtrAcct><Id><Othr><Id>D1</Id></Othr></Id></DbtrAcct><DbtrAgt>"+agent.formatted("BANK-Y")+"</DbtrAgt><CdtrAgt>"+agent.formatted("BANK-Z")+"</CdtrAgt>"
            +"<Cdtr><Nm>C</Nm></Cdtr><CdtrAcct><Id><Othr><Id>C1</Id></Othr></Id></CdtrAcct>%s</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>";
        var c=Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,xml.formatted("<RmtInf><Ustrd>R1</Ustrd></RmtInf>").getBytes(StandardCharsets.UTF_8));
        check("A & B Ltd".equals(c.get(DEBTOR_NAME))&&"5.1".equals(c.get(AMOUNT)),"escaped text and exact amount");
        expect("interop_unrepresentable_remittance_structure",()->Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,
            xml.formatted("<RmtInf><Ustrd>R1</Ustrd><Ustrd>R2</Ustrd></RmtInf>").getBytes(StandardCharsets.UTF_8)));
        expect("interop_unrepresentable_source_element",()->Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,
            xml.formatted("<RmtInf><Strd><AddtlRmtInf>X</AddtlRmtInf></Strd></RmtInf>").getBytes(StandardCharsets.UTF_8)));
        expect("interop_unrepresentable_settlement_terms",()->Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,
            xml.formatted("").replace("<ChrgBr>SLEV</ChrgBr>","<ChrgBr>DEBT</ChrgBr>").getBytes(StandardCharsets.UTF_8)));
        expect("interop_source_schema_invalid",()->Iso20022Translator.extract(profile,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,
            ("<!DOCTYPE Document [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"+xml.formatted("")).getBytes(StandardCharsets.UTF_8)));
        expect("interop_message_unmapped",()->Iso20022Translator.extract(profile,InteropCanonical.Kind.RETURN,IsoProfile.CREDIT,xml.formatted("").getBytes(StandardCharsets.UTF_8)));
        // Partial reversal cannot be carried by camt.056 in this profile.
        var rev=new InteropCanonical(InteropCanonical.Kind.REVERSAL);
        rev.put(MESSAGE_ID,"A1").put(CREATED_AT,now.truncatedTo(ChronoUnit.MILLIS).toString()).put(CANCELLATION_ID,"C1").put(ORIGINAL_MESSAGE_ID,"M1")
           .put(ORIGINAL_END_TO_END_ID,"E1").put(ORIGINAL_TRANSACTION_ID,"T1").put(ORIGINAL_UETR,UUID.randomUUID().toString())
           .put(AMOUNT,"2.00",true).put(ORIGINAL_AMOUNT,"10.25",true).put(CURRENCY,"GHS",true).put(REASON,"DUPL",true);
        expect("interop_partial_reversal_unrepresentable",()->Iso20022Translator.build(profile,rev,IsoProfile.CANCELLATION,"BANK-X","BANK-Z"));
        System.out.println("PASS: ISO 20022 source XSD, XXE, strict allowlist, multi-line/structured remittance, settlement terms and partial reversal refusal");
    }

    private void edition2023()throws Exception{
        var annex=Iso8583Edition2023.fieldDefinitions();
        var defs=new ArrayList<Def>();
        for(int de:List.of(3,4,7,11,21,24,25,30,32,100))defs.add(new Def(de,annex.get(de).kind(),annex.get(de).length(),annex.get(de).size()));
        var bindings=List.of(b(4,AMOUNT,InteropContract.Transform.AMOUNT_2023,true),b(7,CREATED_AT,InteropContract.Transform.TIMESTAMP_DE7_UTC,false),
            b(11,STAN,InteropContract.Transform.TEXT,false),b(21,LIFECYCLE,InteropContract.Transform.TEXT,false),b(24,OPAQUE,InteropContract.Transform.PRESERVE,false),
            b(25,REASON,InteropContract.Transform.REASON_CODE,true),slice(30,0,16,ORIGINAL_AMOUNT,InteropContract.Transform.AMOUNT_2023),
            slice(30,16,16,OPAQUE,InteropContract.Transform.PRESERVE),b(32,DEBTOR_AGENT,InteropContract.Transform.INSTITUTION,true),
            b(100,CREDITOR_AGENT,InteropContract.Transform.INSTITUTION,true));
        var msgs=List.of(new InteropContract.MessageMapping("420","*",InteropCanonical.Kind.REVERSAL,IsoProfile.CANCELLATION,Set.of(4,7,11,21,24,25,32),true,SOURCE));
        var spec=new Spec("T2023",InteropContract.Edition.ISO8583_2023,defs,bindings,msgs,List.of(reason("4000","DUPL")),Map.of(INST_X,"BANK-X",INST_Z,"BANK-Z"));
        var k23=contract(spec);
        var redefined=new ArrayList<>(defs);redefined.removeIf(d->d.de()==4);redefined.add(n(4,12));
        var b2=new ArrayList<>(bindings);b2.removeIf(x->x.de()==4);b2.add(b(4,AMOUNT,InteropContract.Transform.AMOUNT_MINOR,true));
        expect("interop_contract_annex_c_redefinition",()->contract(new Spec("T2",spec.edition(),redefined,b2,msgs,spec.codes(),spec.institutions())));
        var unallocated=List.of(new InteropContract.MessageMapping("499","*",InteropCanonical.Kind.REVERSAL,IsoProfile.CANCELLATION,Set.of(4),true,SOURCE));
        expect("interop_mti_unallocated",()->contract(new Spec("T3",spec.edition(),defs,bindings,unallocated,spec.codes(),spec.institutions())));
        var legacyAmount=List.of(b(4,AMOUNT,InteropContract.Transform.AMOUNT_2023,true));
        var ls=legacy("L");
        var lb=new ArrayList<>(ls.bindings());lb.removeIf(x->x.de()==4);lb.addAll(legacyAmount);
        expect("interop_contract_edition_transform",()->contract(new Spec("L2",ls.edition(),ls.defs(),lb,ls.messages(),ls.codes(),ls.institutions())));
        Instant now=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var f=new TreeMap<Integer,byte[]>();
        f.put(4,ascii("9362000000001025"));f.put(7,ascii(de7(now)));f.put(11,ascii("000000000777"));
        f.put(21,ascii("1TRACE0000000001000000"));f.put(24,ascii("400"));f.put(25,ascii("4000"));f.put(32,ascii(INST_X));
        var raw=new Iso8583Edition2023(Iso8583Codec.Bitmap.BINARY).encode(new Iso8583Codec.Message("420",f));
        var c=Iso8583Translator.decode(k23,raw,now).canonical();
        check(c.kind()==InteropCanonical.Kind.REVERSAL&&"10.25".equals(c.get(AMOUNT))&&"DUPL".equals(c.get(REASON))&&"1TRACE0000000001000000".equals(c.get(LIFECYCLE)),
            "2023 annex amount, lifecycle and reason mapping");
        var partial=new TreeMap<>(f);partial.put(4,ascii("9362000000000200"));partial.put(24,ascii("401"));partial.put(30,ascii("93620000000010259362000000001025"));
        var pc=Iso8583Translator.decode(k23,new Iso8583Edition2023(Iso8583Codec.Bitmap.BINARY).encode(new Iso8583Codec.Message("420",partial)),now).canonical();
        check("10.25".equals(pc.get(ORIGINAL_AMOUNT))&&"2".equals(pc.get(AMOUNT)),"partial reversal amounts exact");
        var bad=new TreeMap<>(f);bad.put(25,ascii("4999"));
        expect("iso8583_2023_reversal_reason",()->Iso8583Translator.decode(k23,new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,annex,8192,3).encode(new Iso8583Codec.Message("420",bad)),now));
        System.out.println("PASS: 2023 Annex C non-redefinition, D.18 MTI allocation, edition-only transforms, Annex amount/lifecycle and partial reversal values");
    }

    private void fuzz()throws Exception{
        Instant now=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        byte[] ok=wire("1200",credit("000000001025",now,"000400","RRN000000400",INST_Z));
        var random=new Random(8583);
        int accepted=0;
        for(int i=0;i<5000;i++){
            byte[] m=ok.clone();
            int edits=1+random.nextInt(4);
            for(int j=0;j<edits;j++)m[random.nextInt(m.length)]=(byte)random.nextInt(256);
            if(random.nextInt(10)==0)m=java.util.Arrays.copyOf(m,random.nextInt(m.length));
            try{Iso8583Translator.decode(k,m,now);accepted++;}
            catch(ClearingException expected){/* fail closed */}
        }
        System.out.println("PASS: 5000 mutated frames fail closed with typed errors only (still decodable="+accepted+")");
    }

    byte[] wire(String mti,Map<Integer,byte[]> fields){return k.codec().encode(new Iso8583Codec.Message(mti,new HashMap<>(fields)));}
    @FunctionalInterface interface Action{Object run()throws Exception;}
    static void expect(String code,Action a){
        try{a.run();}
        catch(ClearingException e){if(!code.equals(e.code()))throw new AssertionError("expected "+code+" got "+e.code());return;}
        catch(Exception e){throw new AssertionError("expected "+code+" got "+e,e);}
        throw new AssertionError("expected failure "+code);
    }
    static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
