package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** An owner-provisioned bilateral ISO 8583 participant contract. The switch compiles in no bank layout:
 * every data element, slice, code and institution identifier comes from this contract, and every entry
 * must cite its source specification clause. Edition rules are enforced structurally. */
public final class InteropContract {
    public enum Edition {
        ISO8583_1987(4,'0'), ISO8583_1993(4,'1'), ISO8583_2003(4,'2'), ISO8583_2023(3,' ');
        final int mtiWidth; final char version;
        Edition(int width,char version){this.mtiWidth=width;this.version=version;}
    }
    /** Closed set of exact value transforms. None pads, truncates, rounds or substitutes. */
    public enum Transform { TEXT, UUID_TEXT, AMOUNT_MINOR, AMOUNT_2023, CURRENCY_NUMERIC, TIMESTAMP_DE7_UTC,
        TIMESTAMP_LOCAL_14, INSTITUTION, ACTION_CODE, REASON_CODE, PRESERVE }
    public record Binding(int de,int offset,Integer length,InteropCanonical.Element element,Transform transform,
                          boolean essential,String source){
        public Binding{
            Objects.requireNonNull(element);Objects.requireNonNull(transform);cite(source);
            if(offset<0||(length!=null&&length<1)||(offset>0&&length==null))throw bad("binding");
        }
    }
    public record MessageMapping(String mti,String processingCode,InteropCanonical.Kind kind,String isoMessage,
                                 Set<Integer> required,boolean outbound,String source){
        public MessageMapping{
            Objects.requireNonNull(kind);cite(source);required=Set.copyOf(required);
            if(mti==null||!mti.matches("[0-9]{3,4}")||processingCode==null||!(processingCode.equals("*")||processingCode.matches("[A-Z0-9]{6}")))
                throw bad("message_mapping");
            if(!InteropCanonical.allowedMessage(kind,isoMessage))throw bad("message_mapping");
        }
    }
    public enum CodeDomain { ACTION, REASON }
    /** ACTION: wire action/response code to ISO status and optional reason. REASON: wire reason to ISO reason. */
    public record Code(CodeDomain domain,String wire,String status,String reason,String source){
        public Code{
            Objects.requireNonNull(domain);cite(source);
            if(wire==null||!wire.matches("[A-Z0-9]{2,4}")||status==null||!(status.equals("*")||status.matches("[A-Z]{4}"))||
                    reason==null||!(reason.equals("*")||reason.matches("[A-Z0-9]{4}")))throw bad("code");
            if(domain==CodeDomain.ACTION?status.equals("*"):(!status.equals("*")||reason.equals("*")))throw bad("code");
        }
    }
    public record Currency(String alpha,String numeric,int exponent){
        public Currency{
            if(alpha==null||!alpha.matches("[A-Z]{3}")||numeric==null||!numeric.matches("[0-9]{3}")||exponent<0||exponent>4)
                throw bad("currency");
        }
    }

    private final String id, specification, switchInstitution, digest;
    private final Edition edition;
    private final Iso8583Codec.Bitmap bitmap;
    private final int maxBytes, skewSeconds; private final Integer stanWidth;
    private final ZoneId zone;
    private final Map<Integer,Iso8583Codec.Field> fields;
    private final Map<Integer,List<Binding>> bindings;
    private final List<MessageMapping> messages;
    private final List<Code> codes;
    private final Map<String,String> institutionToMember, memberToInstitution;
    private final Map<String,Currency> byAlpha, byNumeric;
    private final Iso8583Codec codec;

    public InteropContract(String id,Edition edition,Iso8583Codec.Bitmap bitmap,int maxBytes,String zone,int skewSeconds,
                           String switchInstitution,Integer stanWidth,String specification,
                           Map<Integer,Iso8583Codec.Field> fields,Map<Integer,String> fieldSources,
                           List<Binding> bindings,List<MessageMapping> messages,List<Code> codes,
                           Map<String,String> institutions,List<Currency> currencies){
        if(id==null||!id.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}"))throw bad("id");
        this.id=id;this.edition=Objects.requireNonNull(edition);this.bitmap=Objects.requireNonNull(bitmap);
        this.specification=cite(specification);
        if(skewSeconds<1||skewSeconds>900)throw bad("skew");
        this.maxBytes=maxBytes;this.skewSeconds=skewSeconds;
        try{this.zone=ZoneId.of(zone);}catch(RuntimeException e){throw bad("zone");}
        if((switchInstitution==null)!=(stanWidth==null)||(switchInstitution!=null&&!switchInstitution.matches("[0-9]{1,11}"))||
                (stanWidth!=null&&stanWidth!=6&&stanWidth!=12))throw bad("switch_identity");
        this.switchInstitution=switchInstitution;this.stanWidth=stanWidth;
        if(!fieldSources.keySet().equals(fields.keySet()))throw bad("field_source");
        fieldSources.values().forEach(InteropContract::cite);
        this.fields=Map.copyOf(fields);
        if(edition==Edition.ISO8583_2023){
            // Annex C structural definitions already implemented from the supplied annexes may not be redefined.
            for(var e:Iso8583Edition2023.fieldDefinitions().entrySet())
                if(fields.containsKey(e.getKey())&&!fields.get(e.getKey()).equals(e.getValue()))throw bad("annex_c_redefinition");
        }
        this.codec=new Iso8583Codec(bitmap,this.fields,maxBytes,edition.mtiWidth);
        var grouped=new TreeMap<Integer,List<Binding>>();
        for(Binding b:bindings){
            Iso8583Codec.Field f=fields.get(b.de());
            if(f==null)throw bad("binding_field");
            if(b.length()!=null&&(f.length()!=Iso8583Codec.Length.FIXED||b.offset()+b.length()>f.size()))throw bad("binding_slice");
            if(b.transform()==Transform.AMOUNT_2023&&edition!=Edition.ISO8583_2023)throw bad("edition_transform");
            if(!InteropCanonical.compatible(b.element(),b.transform()))throw bad("binding_transform");
            if(f.kind()==Iso8583Codec.Kind.BINARY&&b.transform()!=Transform.PRESERVE)throw bad("binary_requires_preserve");
            if(f.kind()!=Iso8583Codec.Kind.NUMERIC&&b.transform()!=Transform.TEXT&&b.transform()!=Transform.UUID_TEXT&&
                    b.transform()!=Transform.PRESERVE&&b.transform()!=Transform.ACTION_CODE&&b.transform()!=Transform.REASON_CODE)
                throw bad("numeric_transform_requires_numeric_field");
            grouped.computeIfAbsent(b.de(),k->new ArrayList<>()).add(b);
        }
        var elementSeen=EnumSet.noneOf(InteropCanonical.Element.class);
        for(var e:grouped.entrySet()){
            List<Binding> list=e.getValue();
            list.sort((x,y)->Integer.compare(x.offset(),y.offset()));
            if(list.size()>1||list.getFirst().length()!=null){
                // Slices of one composite element must tile the whole fixed field: no unmapped positions.
                int at=0;
                for(Binding b:list){if(b.length()==null||b.offset()!=at)throw bad("slice_coverage");at+=b.length();}
                if(at!=fields.get(e.getKey()).size())throw bad("slice_coverage");
            }
            for(Binding b:list)if(b.transform()!=Transform.PRESERVE&&!elementSeen.add(b.element()))
                throw bad("element_bound_twice");
        }
        boolean minor=bindings.stream().anyMatch(b->b.transform()==Transform.AMOUNT_MINOR);
        if(minor&&bindings.stream().noneMatch(b->b.transform()==Transform.CURRENCY_NUMERIC))throw bad("amount_requires_currency");
        var frozen=new TreeMap<Integer,List<Binding>>();grouped.forEach((k,v)->frozen.put(k,List.copyOf(v)));
        this.bindings=Collections.unmodifiableMap(frozen);
        var mtiKeys=new HashSet<String>();var kindKeys=new HashSet<String>();
        for(MessageMapping m:messages){
            validMti(m.mti());
            if(!mtiKeys.add(m.mti()+"|"+m.processingCode())||(m.outbound()&&!kindKeys.add(m.kind()+"|"+m.isoMessage())))
                throw bad("message_mapping_duplicate");
            for(int de:m.required())if(!grouped.containsKey(de))throw bad("required_field_unbound");
        }
        this.messages=List.copyOf(messages);
        var actions=new HashSet<String>();var statuses=new HashSet<String>();
        for(Code c:codes){
            if(!actions.add(c.domain()+"|"+c.wire())||!statuses.add(c.domain()+"|"+c.status()+"|"+c.reason()))throw bad("code_duplicate");
            if(edition==Edition.ISO8583_2023&&!c.wire().matches("[0-9]{4}"))throw bad("code_edition");
        }
        this.codes=List.copyOf(codes);
        var i2m=new TreeMap<String,String>();var m2i=new TreeMap<String,String>();
        institutions.forEach((code,member)->{
            if(code==null||!code.matches("[0-9]{1,11}")||member==null||!member.matches("[A-Z0-9][A-Z0-9-]{0,31}")||
                    i2m.put(code,member)!=null||m2i.put(member,code)!=null)throw bad("institution");
        });
        this.institutionToMember=Collections.unmodifiableMap(i2m);this.memberToInstitution=Collections.unmodifiableMap(m2i);
        var a=new TreeMap<String,Currency>();var n=new TreeMap<String,Currency>();
        for(Currency c:currencies)if(a.put(c.alpha(),c)!=null||n.put(c.numeric(),c)!=null)throw bad("currency_duplicate");
        this.byAlpha=Collections.unmodifiableMap(a);this.byNumeric=Collections.unmodifiableMap(n);
        this.digest=computeDigest(fieldSources);
    }

    public String id(){return id;}
    public Edition edition(){return edition;}
    public String digest(){return digest;}
    public ZoneId zone(){return zone;}
    public int skewSeconds(){return skewSeconds;}
    public String switchInstitution(){return switchInstitution;}
    public Integer stanWidth(){return stanWidth;}
    Iso8583Codec codec(){return codec;}
    Iso8583Codec.Field field(int de){return fields.get(de);}
    Map<Integer,List<Binding>> bindings(){return bindings;}
    List<Binding> bindingsFor(InteropCanonical.Element e){
        var out=new ArrayList<Binding>();
        for(var list:bindings.values())for(Binding b:list)if(b.element()==e)out.add(b);
        return out;
    }
    MessageMapping inbound(String mti,String processingCode){
        validMti(mti);
        MessageMapping wildcard=null;
        for(MessageMapping m:messages)if(m.mti().equals(mti)){
            if(m.processingCode().equals(processingCode))return m;
            if(m.processingCode().equals("*"))wildcard=m;
        }
        if(wildcard==null)throw fail("message_unmapped");
        return wildcard;
    }
    MessageMapping outbound(InteropCanonical.Kind kind,String isoMessage){
        for(MessageMapping m:messages)if(m.outbound()&&m.kind()==kind&&m.isoMessage().equals(isoMessage))return m;
        throw fail("message_unmapped");
    }
    Code byWire(CodeDomain d,String wire){
        for(Code c:codes)if(c.domain()==d&&c.wire().equals(wire))return c;
        throw fail(d==CodeDomain.ACTION?"action_code_unmapped":"reason_code_unmapped");
    }
    Code byIso(CodeDomain d,String status,String reason){
        String s=d==CodeDomain.REASON?"*":status,r=reason==null?"*":reason;
        for(Code c:codes)if(c.domain()==d&&c.status().equals(s)&&c.reason().equals(r))return c;
        throw fail(d==CodeDomain.ACTION?"status_code_unmapped":"reason_code_unmapped");
    }
    String member(String institution){String m=institutionToMember.get(institution);if(m==null)throw fail("institution_unmapped");return m;}
    String institution(String member){String i=memberToInstitution.get(member);if(i==null)throw fail("institution_unmapped");return i;}
    Currency currencyAlpha(String alpha){Currency c=byAlpha.get(alpha);if(c==null)throw fail("currency_unmapped");return c;}
    Currency currencyNumeric(String numeric){Currency c=byNumeric.get(numeric);if(c==null)throw fail("currency_unmapped");return c;}

    void validMti(String mti){
        if(mti==null||mti.length()!=edition.mtiWidth||!mti.matches("[0-9]+"))throw fail("mti_edition");
        if(edition==Edition.ISO8583_2023){if(!Iso8583Edition2023.allocated(mti))throw fail("mti_unallocated");}
        else if(mti.charAt(0)!=edition.version)throw fail("mti_edition");
    }

    private String computeDigest(Map<Integer,String> fieldSources){
        var b=new StringBuilder("IPN-INTEROP-CONTRACT-V1\n");
        line(b,id,edition.name(),bitmap.name(),Integer.toString(maxBytes),zone.getId(),Integer.toString(skewSeconds),
            String.valueOf(switchInstitution),String.valueOf(stanWidth),specification);
        new TreeMap<>(fields).forEach((de,f)->line(b,"F",de.toString(),f.kind().name(),f.length().name(),Integer.toString(f.size()),fieldSources.get(de)));
        bindings.values().forEach(l->l.forEach(x->line(b,"B",Integer.toString(x.de()),Integer.toString(x.offset()),String.valueOf(x.length()),
            x.element().name(),x.transform().name(),Boolean.toString(x.essential()),x.source())));
        messages.stream().map(m->List.of("M",m.mti(),m.processingCode(),m.kind().name(),m.isoMessage(),new TreeSet<>(m.required()).toString(),Boolean.toString(m.outbound()),m.source()))
            .sorted((x,y)->String.join("\u0000",x).compareTo(String.join("\u0000",y))).forEach(l->line(b,l.toArray(String[]::new)));
        codes.stream().sorted((x,y)->(x.domain()+x.wire()).compareTo(y.domain()+y.wire())).forEach(c->line(b,"C",c.domain().name(),c.wire(),c.status(),c.reason(),c.source()));
        institutionToMember.forEach((k,v)->line(b,"I",k,v));
        byAlpha.values().forEach(c->line(b,"Y",c.alpha(),c.numeric(),Integer.toString(c.exponent())));
        return IsoProfile.digest(b.toString().getBytes(StandardCharsets.UTF_8));
    }
    private static void line(StringBuilder b,String... parts){
        for(String p:parts){String v=String.valueOf(p);b.append(v.length()).append(':').append(v).append(';');}
        b.append('\n');
    }

    /** Loads an active, unrevoked contract assigned to the participant. The runtime role is read-only. */
    public static InteropContract load(Connection c,String participant)throws SQLException{
        String id;Edition edition;Iso8583Codec.Bitmap bitmap;int max,skew;String zone,switchInst,spec;Integer stan;
        try(var p=c.prepareStatement("""
                SELECT c.* FROM interop_participant_contracts a JOIN interop_contracts c ON c.id=a.contract
                WHERE a.participant=? AND NOT EXISTS(SELECT 1 FROM interop_contract_revocations r WHERE r.contract=c.id)
                """)){
            p.setString(1,participant);
            try(var r=p.executeQuery()){
                if(!r.next())throw fail("contract_unavailable");
                id=r.getString("id");edition=Edition.valueOf(r.getString("edition"));bitmap=Iso8583Codec.Bitmap.valueOf(r.getString("bitmap"));
                max=r.getInt("max_bytes");zone=r.getString("local_zone");skew=r.getInt("clock_skew_seconds");
                switchInst=r.getString("switch_institution");stan=(Integer)r.getObject("stan_width");spec=r.getString("specification");
            }
        }
        var fields=new HashMap<Integer,Iso8583Codec.Field>();var sources=new HashMap<Integer,String>();
        query(c,"SELECT de,kind,length_type,size,source_reference FROM interop_field_definitions WHERE contract=?",id,r->{
            fields.put(r.getInt(1),new Iso8583Codec.Field(Iso8583Codec.Kind.valueOf(r.getString(2)),Iso8583Codec.Length.valueOf(r.getString(3)),r.getInt(4)));
            sources.put(r.getInt(1),r.getString(5));});
        var bindings=new ArrayList<Binding>();
        query(c,"SELECT de,slice_offset,slice_length,element,transform,essential,source_reference FROM interop_field_bindings WHERE contract=?",id,r->{
            try{bindings.add(new Binding(r.getInt(1),r.getInt(2),(Integer)r.getObject(3),InteropCanonical.Element.valueOf(r.getString(4)),
                    Transform.valueOf(r.getString(5)),r.getBoolean(6),r.getString(7)));}
            catch(IllegalArgumentException e){throw bad("binding_unknown");}});
        var messages=new ArrayList<MessageMapping>();
        query(c,"SELECT mti,processing_code,kind,iso_message,required_fields,outbound,source_reference FROM interop_message_mappings WHERE contract=?",id,r->{
            var req=new HashSet<Integer>();for(Object o:(Object[])r.getArray(5).getArray())req.add((Integer)o);
            messages.add(new MessageMapping(r.getString(1),r.getString(2),InteropCanonical.Kind.valueOf(r.getString(3)),r.getString(4),req,
                r.getBoolean(6),r.getString(7)));});
        var codes=new ArrayList<Code>();
        query(c,"SELECT domain,wire_code,iso_status,iso_reason,source_reference FROM interop_code_mappings WHERE contract=?",id,
            r->codes.add(new Code(CodeDomain.valueOf(r.getString(1)),r.getString(2),r.getString(3),r.getString(4),r.getString(5))));
        var inst=new HashMap<String,String>();
        query(c,"SELECT institution_code,participant FROM interop_institutions WHERE contract=?",id,r->inst.put(r.getString(1),r.getString(2)));
        var cur=new ArrayList<Currency>();
        query(c,"SELECT alpha,numeric_code,exponent FROM interop_currencies WHERE contract=?",id,r->cur.add(new Currency(r.getString(1),r.getString(2),r.getInt(3))));
        return new InteropContract(id,edition,bitmap,max,zone,skew,switchInst,stan,spec,fields,sources,bindings,messages,codes,inst,cur);
    }
    @FunctionalInterface private interface Row{void accept(java.sql.ResultSet r)throws SQLException;}
    private static void query(Connection c,String sql,String id,Row row)throws SQLException{
        try(var p=c.prepareStatement(sql)){p.setString(1,id);try(var r=p.executeQuery()){while(r.next())row.accept(r);}}
    }
    private static String cite(String s){
        if(s==null||s.isBlank()||s.length()>500)throw bad("source_reference_required");return s;
    }
    private static ClearingException bad(String code){return new ClearingException("interop_contract_"+code);}
    static ClearingException fail(String code){return new ClearingException("interop_"+code);}
}
