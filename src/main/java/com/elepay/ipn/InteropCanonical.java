package com.elepay.ipn;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Pattern;

/** Protocol-neutral semantic transaction inside the translation engine. Values are held in exact canonical
 * text form; nothing is inferred. Opaque ISO 8583 elements and any source value that the destination cannot
 * carry are retained verbatim in {@link #preserved()} and persisted as translation evidence. */
public final class InteropCanonical {
    public enum Kind { FINANCIAL_REQUEST, FINANCIAL_RESPONSE, STATUS_REPORT, INQUIRY, RETURN, REVERSAL }
    public enum Element {
        DEBTOR_AGENT, CREDITOR_AGENT, AMOUNT, CURRENCY, ORIGINAL_AMOUNT, CREATED_AT,
        STAN, RRN, LIFECYCLE, UETR, MESSAGE_ID, END_TO_END_ID, TRANSACTION_ID, RETURN_ID, CANCELLATION_ID,
        ORIGINAL_MESSAGE_ID, ORIGINAL_END_TO_END_ID, ORIGINAL_TRANSACTION_ID, ORIGINAL_UETR,
        ORIGINAL_STAN, ORIGINAL_RRN, ORIGINAL_LIFECYCLE, ORIGINAL_CREATED_AT,
        DEBTOR_NAME, DEBTOR_ACCOUNT, CREDITOR_NAME, CREDITOR_ACCOUNT, REMITTANCE, STATUS, REASON, OPAQUE
    }
    /** Elements whose loss would change the financial meaning. Identifiers outside this set are
     * still never dropped silently: they are retained in the registry and translation evidence. */
    static final Set<Element> ESSENTIAL=Collections.unmodifiableSet(EnumSet.of(Element.DEBTOR_AGENT,Element.CREDITOR_AGENT,
        Element.AMOUNT,Element.CURRENCY,Element.ORIGINAL_AMOUNT,Element.DEBTOR_NAME,Element.DEBTOR_ACCOUNT,Element.CREDITOR_NAME,
        Element.CREDITOR_ACCOUNT,Element.REMITTANCE,Element.STATUS,Element.REASON,Element.RETURN_ID,Element.CANCELLATION_ID));
    static final Set<Element> ORIGINAL_REFERENCES=Collections.unmodifiableSet(EnumSet.of(Element.ORIGINAL_MESSAGE_ID,
        Element.ORIGINAL_END_TO_END_ID,Element.ORIGINAL_TRANSACTION_ID,Element.ORIGINAL_UETR,Element.ORIGINAL_STAN,
        Element.ORIGINAL_RRN,Element.ORIGINAL_LIFECYCLE));
    private static final Pattern MEMBER=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
    private static final Pattern ID=Pattern.compile("[A-Za-z0-9][A-Za-z0-9._/-]{0,34}");
    private static final Pattern ASCII=Pattern.compile("[\\x20-\\x7e]+");

    private final Kind kind;
    private final EnumMap<Element,String> values=new EnumMap<>(Element.class);
    private final EnumSet<Element> essential=EnumSet.noneOf(Element.class);
    private final TreeMap<String,String> preserved=new TreeMap<>();

    public InteropCanonical(Kind kind){this.kind=Objects.requireNonNull(kind);}
    public Kind kind(){return kind;}
    public String get(Element e){return values.get(e);}
    public boolean has(Element e){return values.containsKey(e);}
    public Map<Element,String> values(){return Collections.unmodifiableMap(new EnumMap<>(values));}
    public Map<String,String> preserved(){return Collections.unmodifiableMap(new TreeMap<>(preserved));}
    boolean essential(Element e){return essential.contains(e)||ESSENTIAL.contains(e);}

    /** Sets a value once; a second, different value for the same element is a conflict, never an overwrite. */
    public InteropCanonical put(Element e,String value,boolean essentialBinding){
        Objects.requireNonNull(e);
        if(e==Element.OPAQUE)throw fail("opaque_requires_preserve");
        String v=validate(e,value);
        String prior=values.putIfAbsent(e,v);
        if(prior!=null&&!prior.equals(v))throw fail("element_conflict");
        if(essentialBinding)essential.add(e);
        return this;
    }
    public InteropCanonical put(Element e,String value){return put(e,value,false);}
    /** Copy for a new protocol role, omitting the named elements; preserved evidence is carried over. */
    InteropCanonical copyWithout(Set<Element> omit){
        var c=new InteropCanonical(kind);
        values.forEach((k,v)->{if(!omit.contains(k)){c.values.put(k,v);if(essential.contains(k))c.essential.add(k);}});
        c.preserved.putAll(preserved);
        return c;
    }
    /** Retains bytes or a value that the destination protocol cannot carry. */
    void preserve(String key,String value){
        if(key==null||value==null||preserved.containsKey(key))throw fail("preserve_conflict");
        preserved.put(key,value);
    }
    void preserveBytes(String key,byte[] raw){preserve(key,"hex:"+HexFormat.of().formatHex(raw));}
    public BigDecimal amount(Element e){String v=values.get(e);return v==null?null:new BigDecimal(v);}
    public UUID uuid(Element e){String v=values.get(e);return v==null?null:UUID.fromString(v);}
    public Instant instant(Element e){String v=values.get(e);return v==null?null:Instant.parse(v);}

    /** Stable, unambiguous serialization persisted with the translation record. */
    public String serialize(){
        var b=new StringBuilder("IPN-CANONICAL-V1;").append(kind.name()).append('\n');
        values.forEach((k,v)->b.append(k.name()).append(essential(k)?"!":"").append('=').append(v.length()).append(':').append(v).append('\n'));
        return b.toString();
    }
    /** Essential element lines of a serialization, for exact retry comparison. */
    static Set<String> essentialLines(String serialized){
        var out=new java.util.TreeSet<String>();
        for(String line:serialized.split("\n"))if(line.matches("[A-Z_]+!=.*"))out.add(line);
        return out;
    }
    public String serializePreserved(){
        var b=new StringBuilder("IPN-PRESERVED-V1\n");
        preserved.forEach((k,v)->b.append(k.length()).append(':').append(k).append('=').append(v.length()).append(':').append(v).append('\n'));
        return b.toString();
    }

    static boolean allowedMessage(Kind kind,String message){
        if(message==null)return false;
        return switch(kind){
            case FINANCIAL_REQUEST -> message.equals(IsoProfile.CREDIT);
            case FINANCIAL_RESPONSE, STATUS_REPORT -> message.equals(IsoProfile.STATUS);
            case INQUIRY -> message.equals(IsoProfile.INQUIRY);
            case RETURN -> message.equals(IsoProfile.RETURN);
            case REVERSAL -> message.equals(IsoProfile.CANCELLATION)||message.equals(IsoProfile.RETURN);
        };
    }
    static boolean compatible(Element e,InteropContract.Transform t){
        return switch(t){
            case PRESERVE -> e==Element.OPAQUE;
            case UUID_TEXT -> e==Element.UETR||e==Element.ORIGINAL_UETR;
            case AMOUNT_MINOR, AMOUNT_2023 -> e==Element.AMOUNT||e==Element.ORIGINAL_AMOUNT;
            case CURRENCY_NUMERIC -> e==Element.CURRENCY;
            case TIMESTAMP_DE7_UTC, TIMESTAMP_LOCAL_14 -> e==Element.CREATED_AT||e==Element.ORIGINAL_CREATED_AT;
            case INSTITUTION -> e==Element.DEBTOR_AGENT||e==Element.CREDITOR_AGENT;
            case ACTION_CODE -> e==Element.STATUS;
            case REASON_CODE -> e==Element.REASON;
            case TEXT -> switch(e){
                case STAN, RRN, LIFECYCLE, MESSAGE_ID, END_TO_END_ID, TRANSACTION_ID, RETURN_ID, CANCELLATION_ID,
                     ORIGINAL_MESSAGE_ID, ORIGINAL_END_TO_END_ID, ORIGINAL_TRANSACTION_ID, ORIGINAL_STAN, ORIGINAL_RRN,
                     ORIGINAL_LIFECYCLE, DEBTOR_NAME, DEBTOR_ACCOUNT, CREDITOR_NAME, CREDITOR_ACCOUNT, REMITTANCE -> true;
                default -> false;
            };
        };
    }
    static String validate(Element e,String v){
        if(v==null||v.isEmpty())throw fail("element_empty");
        boolean ok=switch(e){
            case DEBTOR_AGENT, CREDITOR_AGENT -> MEMBER.matcher(v).matches();
            case AMOUNT, ORIGINAL_AMOUNT -> v.matches("[0-9]{1,20}(\\.[0-9]{1,4})?")&&new BigDecimal(v).signum()>0;
            case CURRENCY -> v.matches("[A-Z]{3}");
            case CREATED_AT, ORIGINAL_CREATED_AT -> instantOk(v);
            case STAN, ORIGINAL_STAN -> v.matches("[0-9]{1,12}");
            case RRN, ORIGINAL_RRN -> v.length()<=12&&ASCII.matcher(v).matches()&&!v.isBlank();
            case LIFECYCLE, ORIGINAL_LIFECYCLE -> v.length()<=32&&ASCII.matcher(v).matches()&&!v.isBlank();
            case UETR, ORIGINAL_UETR -> uuidOk(v);
            case MESSAGE_ID, END_TO_END_ID, TRANSACTION_ID, RETURN_ID, CANCELLATION_ID, ORIGINAL_MESSAGE_ID,
                 ORIGINAL_END_TO_END_ID, ORIGINAL_TRANSACTION_ID -> ID.matcher(v).matches();
            case DEBTOR_NAME, CREDITOR_NAME, REMITTANCE -> v.codePointCount(0,v.length())<=140&&text(v);
            case DEBTOR_ACCOUNT, CREDITOR_ACCOUNT -> v.codePointCount(0,v.length())<=34&&text(v);
            case STATUS -> v.matches("[A-Z]{4}");
            case REASON -> v.matches("[A-Z0-9]{4}");
            case OPAQUE -> false;
        };
        if(!ok)throw fail("element_invalid_"+e.name().toLowerCase(java.util.Locale.ROOT));
        // One canonical text per amount, whatever the source scale ("2.00" and "2" are the same value).
        if(e==Element.AMOUNT||e==Element.ORIGINAL_AMOUNT)return new BigDecimal(v).stripTrailingZeros().toPlainString();
        return v;
    }
    private static boolean text(String v){
        if(v.isBlank())return false;
        return v.codePoints().noneMatch(cp->Character.isISOControl(cp)||Character.getType(cp)==Character.SURROGATE||cp==0xFFFE||cp==0xFFFF);
    }
    private static boolean instantOk(String v){
        try{return Instant.parse(v).toString().equals(v);}catch(RuntimeException x){return false;}
    }
    private static boolean uuidOk(String v){
        try{UUID u=UUID.fromString(v);return u.toString().equals(v)&&u.version()==4&&u.variant()==2;}catch(RuntimeException x){return false;}
    }
    /** Elements present in the canonical record but absent from a destination's consumed set. */
    List<Element> unconsumed(Set<Element> consumed){
        var out=new ArrayList<Element>();
        for(Element e:values.keySet())if(!consumed.contains(e))out.add(e);
        return out;
    }
    static ClearingException fail(String code){return new ClearingException("interop_"+code);}
}
