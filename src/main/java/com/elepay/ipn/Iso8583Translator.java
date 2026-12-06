package com.elepay.ipn;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Exact ISO 8583 wire <-> canonical conversion under one participant contract.
 * Every present data element must be bound; every essential canonical value must be transmitted. */
final class Iso8583Translator {
    /** Original-data timestamps refer to an earlier exchange; they are matched through the registry. */
    static final Duration ORIGINAL_WINDOW=Duration.ofDays(30);
    private static final DateTimeFormatter LOCAL14=DateTimeFormatter.ofPattern("uuuuMMddHHmmss").withResolverStyle(ResolverStyle.STRICT);
    private Iso8583Translator(){}
    record Decoded(InteropContract.MessageMapping mapping,InteropCanonical canonical,Iso8583Codec.Message message){}
    record Encoded(byte[] bytes,Iso8583Codec.Message message){
        Encoded{bytes=bytes.clone();}
        @Override public byte[] bytes(){return bytes.clone();}
    }

    /** @param trusted authenticated signing instant, the only source for the year omitted by DE7. */
    static Decoded decode(InteropContract k,byte[] raw,Instant trusted){return decode(k,raw,trusted,null);}
    /** @param maxAge permitted age of DE7 for responses that echo the request transmission time; null uses the skew. */
    static Decoded decode(InteropContract k,byte[] raw,Instant trusted,Duration maxAge){
        if(trusted==null)throw fail("trusted_time_required");
        Iso8583Codec.Message m=k.codec().decode(raw);
        k.validMti(m.mti());
        if(k.edition()==InteropContract.Edition.ISO8583_2023)Iso8583Edition2023.validateMessage(m);
        String pc=ascii(m.field(3));
        var mapping=k.inbound(m.mti(),pc==null?"":pc);
        var fields=m.fields();
        for(int de:mapping.required())if(!fields.containsKey(de))throw fail("missing_mandatory_field");
        var c=new InteropCanonical(mapping.kind());
        // Currency and institutions first: amounts depend on the currency exponent.
        List<Map.Entry<Integer,byte[]>> ordered=new ArrayList<>(fields.entrySet());
        ordered.sort((a,b)->Integer.compare(rank(k,a.getKey()),rank(k,b.getKey())));
        for(var e:ordered){
            int de=e.getKey();byte[] value=e.getValue();
            var list=k.bindings().get(de);
            if(list==null){
                if(de==3&&!mapping.processingCode().equals("*"))continue; // consumed by the message mapping
                throw fail("unmapped_data_element");
            }
            for(var b:list){
                byte[] part=b.length()==null?value:Arrays.copyOfRange(value,b.offset(),b.offset()+b.length());
                decodeOne(k,c,b,part,trusted,maxAge);
            }
        }
        return new Decoded(mapping,c,m);
    }

    private static int rank(InteropContract k,int de){
        var list=k.bindings().get(de);
        if(list==null)return 3;
        for(var b:list){
            if(b.transform()==InteropContract.Transform.CURRENCY_NUMERIC||b.transform()==InteropContract.Transform.AMOUNT_2023)return 0;
            if(b.transform()==InteropContract.Transform.INSTITUTION)return 1;
        }
        return 2;
    }

    private static void decodeOne(InteropContract k,InteropCanonical c,InteropContract.Binding b,byte[] part,Instant trusted,Duration maxAge){
        String v=new String(part,StandardCharsets.US_ASCII);
        var e=b.element();boolean ess=b.essential();
        switch(b.transform()){
            case PRESERVE -> c.preserveBytes("DE"+b.de()+(b.length()==null?"":"@"+b.offset()),part);
            case TEXT, UUID_TEXT -> c.put(e,v,ess);
            case INSTITUTION -> c.put(e,k.member(v),ess);
            case CURRENCY_NUMERIC -> c.put(e,k.currencyNumeric(v).alpha(),ess);
            case AMOUNT_MINOR -> {
                String alpha=c.get(InteropCanonical.Element.CURRENCY);
                if(alpha==null)throw fail("amount_currency_unknown");
                int exp=k.currencyAlpha(alpha).exponent();
                c.put(e,WireValues.decimal(v,exp,v.length()).toPlainString(),ess);
            }
            case AMOUNT_2023 -> {
                var a=Iso8583Edition2023.amount(v);
                var cur=k.currencyNumeric(a.currency());
                if(cur.exponent()!=a.exponent())throw fail("amount_exponent_mismatch");
                c.put(InteropCanonical.Element.CURRENCY,cur.alpha(),true);
                c.put(e,a.decimal().toPlainString(),ess);
            }
            case TIMESTAMP_DE7_UTC -> c.put(e,de7(v,trusted,k.skewSeconds(),e==InteropCanonical.Element.ORIGINAL_CREATED_AT?ORIGINAL_WINDOW:maxAge).toString(),ess);
            case TIMESTAMP_LOCAL_14 -> {
                LocalDateTime local;
                try{local=LocalDateTime.parse(v,LOCAL14);}catch(java.time.DateTimeException x){throw fail("timestamp_invalid");}
                var offsets=k.zone().getRules().getValidOffsets(local);
                if(offsets.size()!=1)throw fail("timestamp_ambiguous");
                c.put(e,local.toInstant(offsets.getFirst()).toString(),ess);
            }
            case ACTION_CODE -> {
                var code=k.byWire(InteropContract.CodeDomain.ACTION,v);
                c.put(InteropCanonical.Element.STATUS,code.status(),true);
                if(!code.reason().equals("*"))c.put(InteropCanonical.Element.REASON,code.reason(),true);
            }
            case REASON_CODE -> c.put(InteropCanonical.Element.REASON,k.byWire(InteropContract.CodeDomain.REASON,v).reason(),true);
        }
    }

    /** DE7 carries no year. Accept exactly one candidate within the contract's skew of the signed instant. */
    static Instant de7(String v,Instant trusted,int skew,Duration maxAge){
        Duration past=maxAge==null?Duration.ofSeconds(skew):maxAge;
        if(past.isNegative()||past.compareTo(Duration.ofDays(180))>0)throw fail("timestamp_window_invalid");
        if(v==null||!v.matches("[0-9]{10}"))throw fail("timestamp_invalid");
        int year=trusted.atOffset(ZoneOffset.UTC).getYear();
        Instant found=null;boolean valid=false;
        for(int y=year-1;y<=year+1;y++){
            Instant candidate;
            try{candidate=LocalDateTime.parse(y+v,LOCAL14).toInstant(ZoneOffset.UTC);valid=true;}catch(java.time.DateTimeException x){continue;}
            if(!candidate.isAfter(trusted.plusSeconds(skew))&&!candidate.isBefore(trusted.minus(past))){
                if(found!=null)throw fail("timestamp_ambiguous");
                found=candidate;
            }
        }
        if(!valid)throw fail("timestamp_invalid");
        if(found==null)throw fail("timestamp_out_of_window");
        return found;
    }

    /** @param transmitted switch transmission instant for DE7 (whole seconds), distinct from the source creation time. */
    static Encoded encode(InteropContract k,InteropCanonical c,InteropContract.MessageMapping mapping,Instant transmitted){
        if(!InteropCanonical.allowedMessage(c.kind(),mapping.isoMessage())||mapping.kind()!=c.kind())throw fail("message_unmapped");
        var out=new TreeMap<Integer,byte[]>();
        var consumed=EnumSet.noneOf(InteropCanonical.Element.class);
        for(var entry:k.bindings().entrySet()){
            int de=entry.getKey();var list=entry.getValue();
            var f=k.field(de);
            var parts=new ArrayList<byte[]>();
            int present=0;
            for(var b:list){
                if(b.transform()==InteropContract.Transform.PRESERVE){parts.add(null);continue;}
                byte[] p=encodeOne(k,c,b,f,transmitted,consumed);
                parts.add(p);if(p!=null)present++;
            }
            if(present==0)continue;
            if(present!=list.size())throw fail("composite_incomplete");
            int total=0;for(byte[] p:parts)total+=p.length;
            byte[] value=new byte[total];int at=0;for(byte[] p:parts){System.arraycopy(p,0,value,at,p.length);at+=p.length;}
            out.put(de,value);
        }
        if(!mapping.processingCode().equals("*")){
            if(k.field(3)==null||out.containsKey(3))throw fail("processing_code_conflict");
            out.put(3,mapping.processingCode().getBytes(StandardCharsets.US_ASCII));
        }
        for(int de:mapping.required())if(!out.containsKey(de))throw fail("missing_mandatory_field");
        checkLoss(c,consumed);
        var message=new Iso8583Codec.Message(mapping.mti(),out);
        k.validMti(mapping.mti());
        if(k.edition()==InteropContract.Edition.ISO8583_2023)Iso8583Edition2023.validateMessage(message);
        return new Encoded(k.codec().encode(message),message);
    }

    private static byte[] encodeOne(InteropContract k,InteropCanonical c,InteropContract.Binding b,Iso8583Codec.Field f,
                                    Instant transmitted,Set<InteropCanonical.Element> consumed){
        var e=b.element();
        int width=b.length()!=null?b.length():f.size();
        boolean fixed=b.length()!=null||f.length()==Iso8583Codec.Length.FIXED;
        String wire;
        switch(b.transform()){
            case TIMESTAMP_DE7_UTC -> {
                if(e!=InteropCanonical.Element.CREATED_AT)return value(k,c,e,b,width,fixed,consumed,f);
                if(transmitted==null||transmitted.getNano()!=0)throw fail("transmission_time_invalid");
                // DE7 is this message's transmission time; the source creation time stays in evidence.
                if(c.has(e))c.preserve("source."+e.name(),c.get(e));
                consumed.add(e);
                return WireValues.transmissionTime(transmitted).getBytes(StandardCharsets.US_ASCII);
            }
            case ACTION_CODE -> {
                String status=c.get(InteropCanonical.Element.STATUS);
                if(status==null)return null;
                var code=k.byIso(InteropContract.CodeDomain.ACTION,status,c.get(InteropCanonical.Element.REASON));
                consumed.add(InteropCanonical.Element.STATUS);
                if(!code.reason().equals("*"))consumed.add(InteropCanonical.Element.REASON);
                wire=code.wire();
            }
            case AMOUNT_2023 -> {
                String amount=c.get(e);if(amount==null)return null;
                var cur=k.currencyAlpha(require(c,InteropCanonical.Element.CURRENCY));
                wire=cur.numeric()+cur.exponent()+WireValues.minorUnits(new BigDecimal(amount),cur.exponent(),12);
                consumed.add(e);consumed.add(InteropCanonical.Element.CURRENCY);
            }
            default -> {return value(k,c,e,b,width,fixed,consumed,f);}
        }
        byte[] out=checked(wire,width,fixed,f);
        if(out==null)throw fail("unrepresentable_"+e.name().toLowerCase(java.util.Locale.ROOT));
        return out;
    }

    private static byte[] value(InteropContract k,InteropCanonical c,InteropCanonical.Element e,InteropContract.Binding b,int width,boolean fixed,
                                Set<InteropCanonical.Element> consumed,Iso8583Codec.Field f){
        String v=c.get(e);
        if(v==null)return null;
        String wire;
        try{
            wire=switch(b.transform()){
                case TEXT, UUID_TEXT -> v;
                case INSTITUTION -> k.institution(v);
                case CURRENCY_NUMERIC -> k.currencyAlpha(v).numeric();
                case REASON_CODE -> k.byIso(InteropContract.CodeDomain.REASON,null,v).wire();
                case AMOUNT_MINOR -> WireValues.minorUnits(new BigDecimal(v),
                    k.currencyAlpha(require(c,InteropCanonical.Element.CURRENCY)).exponent(),width);
                case TIMESTAMP_DE7_UTC -> {
                    Instant t=Instant.parse(v);
                    if(t.getNano()!=0){if(b.essential())throw fail("timestamp_precision");c.preserve("source."+e.name(),v);t=t.truncatedTo(ChronoUnit.SECONDS);}
                    yield WireValues.transmissionTime(t);
                }
                case TIMESTAMP_LOCAL_14 -> {
                    Instant t=Instant.parse(v);
                    if(t.getNano()!=0){if(b.essential())throw fail("timestamp_precision");c.preserve("source."+e.name(),v);t=t.truncatedTo(ChronoUnit.SECONDS);}
                    yield LOCAL14.format(t.atZone(k.zone()).toLocalDateTime());
                }
                default -> throw fail("transform_unsupported");
            };
        }catch(ClearingException x){
            if(x.code().startsWith("wire_"))return unrepresentable(c,e,b);
            throw x;
        }
        byte[] out=checked(wire,width,fixed,f);
        if(out==null)return unrepresentable(c,e,b);
        consumed.add(e);
        return out;
    }

    /** Exact width and character set or nothing. No padding, truncation or substitution. */
    private static byte[] checked(String wire,int width,boolean fixed,Iso8583Codec.Field f){
        if(wire.isEmpty()||wire.length()>width||(fixed&&wire.length()!=width))return null;
        for(int i=0;i<wire.length();i++){
            char ch=wire.charAt(i);
            if(ch<32||ch>126)return null;
            if(f.kind()==Iso8583Codec.Kind.NUMERIC&&(ch<'0'||ch>'9'))return null;
        }
        return wire.getBytes(StandardCharsets.US_ASCII);
    }
    private static byte[] unrepresentable(InteropCanonical c,InteropCanonical.Element e,InteropContract.Binding b){
        if(b.essential()||c.essential(e))throw fail("unrepresentable_"+e.name().toLowerCase(java.util.Locale.ROOT));
        return null; // left unconsumed: checkLoss preserves it in evidence
    }
    static void checkLoss(InteropCanonical c,Set<InteropCanonical.Element> consumed){
        for(var e:c.unconsumed(consumed)){
            if(c.essential(e))throw fail("unrepresentable_"+e.name().toLowerCase(java.util.Locale.ROOT));
            c.preserve("source."+e.name(),c.get(e));
        }
        var kind=c.kind();
        if(kind!=InteropCanonical.Kind.FINANCIAL_REQUEST){
            var refs=EnumSet.copyOf(InteropCanonical.ORIGINAL_REFERENCES);
            refs.add(InteropCanonical.Element.STAN);refs.add(InteropCanonical.Element.RRN);refs.add(InteropCanonical.Element.LIFECYCLE);
            refs.retainAll(consumed);
            if(refs.isEmpty())throw fail("original_reference_unrepresentable");
        }
    }
    private static String require(InteropCanonical c,InteropCanonical.Element e){
        String v=c.get(e);if(v==null)throw fail("missing_element_"+e.name().toLowerCase(java.util.Locale.ROOT));return v;
    }
    private static String ascii(byte[] b){return b==null?null:new String(b,StandardCharsets.US_ASCII);}
    private static ClearingException fail(String code){return new ClearingException("interop_"+code);}
}
