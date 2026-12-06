package com.elepay.ipn;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Annex B/C/D/E/F derived structural subset of 2023. Not a full network profile.
 * Deliberately not connected to the legacy financial router. */
public final class Iso8583Edition2023 {
    private static final DateTimeFormatter LOCAL=DateTimeFormatter.ofPattern("uuuuMMddHHmmss").withResolverStyle(ResolverStyle.STRICT);
    private static final Set<String> ORIGINAL=Set.of("100","101","120","121","140","200","201","220","221","240");
    private static final Set<String> REVERSAL=Set.of("420","421","440");
    // Table D.18: allocated identifiers only, not every possible digit combination.
    private static final Set<String> ALLOCATED=Set.of(
        "100","101","110","120","121","130","140","150","104","105","114","124","125","134","144","154",
        "200","201","210","220","221","230","240","250","340","350","362","372",
        "304","305","314","324","325","334","344","354","364","374",
        "420","421","430","440","450","422","423","432","442","452",
        "500","501","510","520","521","530","540","550","502","503","512","522","523","532","542","552",
        "640","650","602","603","612","662","672","604","605","614","624","625","634","644","654",
        "720","721","730","740","750","722","723","732","742","752","804","805","814","824","825","834","844","854");
    // Conservative selected action-code subset. No acceptance of reserved ranges.
    private static final Set<String> DECISION_ACTIONS=Set.of("0000","0002","1000","1010","1015","1016","1022","1030");
    private static final Set<String> REVERSAL_REASONS=Set.of("4000","4001","4002","4003","4004","4005","4006","4007",
        "4008","4009","4010","4011","4012","4013","4014","4015","4016","4017","4018","4019","4020","4021");
    private static final Map<Integer,Iso8583Codec.Field> FIELDS=Map.ofEntries(
        Map.entry(3,t(6)),Map.entry(4,n(16)),Map.entry(7,n(10)),Map.entry(11,n(12)),
        Map.entry(12,n(14)),Map.entry(21,t(22)),Map.entry(24,n(3)),Map.entry(25,n(4)),
        Map.entry(30,n(32)),Map.entry(32,varN(11)),Map.entry(33,varN(11)),Map.entry(39,n(4)),
        Map.entry(56,varN(41)),Map.entry(100,varN(11)));
    private final Iso8583Codec codec;
    /** Annex C structural field definitions implemented from the supplied annexes. */
    static Map<Integer,Iso8583Codec.Field> fieldDefinitions(){return FIELDS;}
    /** Annex D table D.18 allocated message type identifiers. */
    static boolean allocated(String mti){return mti!=null&&ALLOCATED.contains(mti);}
    /** Annex D.3 decision subset or reversal acceptance accepted by this structural profile. */
    static void validateMessage(Iso8583Codec.Message m){validate(m);}
    public Iso8583Edition2023(Iso8583Codec.Bitmap bitmap){codec=new Iso8583Codec(bitmap,FIELDS,8192,3);}
    public byte[] encode(Iso8583Codec.Message m){validate(m);return codec.encode(m);}
    public Iso8583Codec.Message decode(byte[] raw){var m=codec.decode(raw);validate(m);return m;}

    /** Annex C.1 and C.3 amount fields, exact Ghana minor-unit restriction. */
    public record Amount(String currency,int exponent,long units){
        public Amount{
            if(!"936".equals(currency)||exponent!=2||units<0||units>999999999999L)throw bad("amount");
        }
        public BigDecimal decimal(){return BigDecimal.valueOf(units,exponent);}
    }
    public static Amount amount(String value){
        if(value==null||!value.matches("[0-9]{16}"))throw bad("amount");
        return new Amount(value.substring(0,3),value.charAt(3)-'0',Long.parseLong(value.substring(4)));
    }
    /** Annex C.3.9: 1+15+2+4. Private restricted alphanumeric trace format.
     * Zero sequence/token supported; no claim to validate a cryptographic token. */
    public record Lifecycle(String support,String trace,String sequence,String token){
        public Lifecycle{
            if(support==null||!support.matches("[12]")||trace==null||!trace.matches("[A-Z0-9]{15}")||
                    sequence==null||!sequence.matches("[0-9]{2}")||token==null||!token.matches("[0-9]{4}"))
                throw bad("lifecycle");
        }
        public String value(){return support+trace+sequence+token;}
    }
    public static Lifecycle lifecycle(String value){
        if(value==null||value.length()!=22)throw bad("lifecycle");
        return new Lifecycle(value.substring(0,1),value.substring(1,16),value.substring(16,18),value.substring(18));
    }
    /** Annex F message matching. Caller MUST first scope to authenticated exchange participants. */
    public static boolean messageMatches(Iso8583Codec.Message request,Iso8583Codec.Message response){
        if(request==null||response==null)return false;
        String expected=switch(request.mti()){
            case "100","101"->"110";case "120","121"->"130";case "200","201"->"210";
            case "220","221"->"230";case "420","421"->"430";case "440"->"450";default->null;
        };
        String stan=field(request,11);
        return expected!=null&&expected.equals(response.mti())&&stan!=null&&stan.matches("[0-9]{12}")&&stan.equals(field(response,11));
    }
    /** Annex F transaction matching; exact full identifier for one presentment.
     * Multipresentment grouping is intentionally a separate operation. */
    public static boolean sameLifecycle(Lifecycle a,Lifecycle b){return Objects.requireNonNull(a).equals(Objects.requireNonNull(b));}
    public static boolean sameAuthorizationGroup(Lifecycle a,Lifecycle b){
        return Objects.requireNonNull(a).support().equals(Objects.requireNonNull(b).support())&&a.trace().equals(b.trace());
    }
    /** Pre-check only. No funds move. DE56 and complete mandatory/conditional rules need scheme agreement.
     * Do not use this function as authorization to execute a reversal. */
    public static Amount checkReversalAmount(Iso8583Codec.Message original,Iso8583Codec.Message reversal){
        if(original==null||reversal==null||!ORIGINAL.contains(original.mti())||!REVERSAL.contains(reversal.mti()))throw bad("reversal_class");
        if(!sameLifecycle(lifecycle(field(original,21)),lifecycle(field(reversal,21))))throw bad("lifecycle_mismatch");
        if(!Objects.equals(field(original,3),field(reversal,3))||field(original,3)==null||
                !Objects.equals(field(original,32),field(reversal,32))||field(original,32)==null)throw bad("original_reference");
        Amount initial=amount(field(original,4)),requested=amount(field(reversal,4));
        if(requested.units()==0||requested.units()>initial.units())throw bad("reversal_amount");
        String amounts=field(reversal,30);
        if(requested.units()<initial.units()&&(amounts==null||amounts.length()!=32||
                !amount(amounts.substring(0,16)).equals(initial)))throw bad("original_amount");
        if(amounts!=null&&(amounts.length()!=32||!amount(amounts.substring(0,16)).equals(initial)))throw bad("original_amount");
        String function=field(reversal,24),reason=field(reversal,25);
        if(!(requested.units()==initial.units()?"400":"401").equals(function))throw bad("reversal_function");
        if(reason==null||!REVERSAL_REASONS.contains(reason))throw bad("reversal_reason");
        return requested;
    }
    private static void validate(Iso8583Codec.Message m){
        if(m==null||!ALLOCATED.contains(m.mti()))throw bad("mti");
        String action=field(m,39);
        if(action!=null){
            boolean allowed=switch(m.mti()){
                case "110","114","210","120","121","124","125","140","144","220","221","240" -> DECISION_ACTIONS.contains(action);
                case "430","432","440","442" -> "4000".equals(action);
                default -> false;
            };
            if(!allowed)throw bad("action_code");
        }
        String function=field(m,24),reason=field(m,25);
        if(REVERSAL.contains(m.mti())){
            if(!Set.of("400","401").contains(function==null?"":function))throw bad("reversal_function");
            if(reason==null||!REVERSAL_REASONS.contains(reason))throw bad("reversal_reason");
        }
        String p=field(m,3);if(p!=null&&!p.matches("[A-Z0-9]{6}"))throw bad("processing");
        String a=field(m,4);if(a!=null)amount(a);
        String id=field(m,21);if(id!=null)lifecycle(id);
        String stamp=field(m,12);
        if(stamp!=null)try{LocalDateTime.parse(stamp,LOCAL);}catch(java.time.DateTimeException e){throw bad("date");}
        String original=field(m,30);
        if(original!=null){
            if(!original.matches("[0-9]{32}"))throw bad("original_amount");
            amount(original.substring(0,16));
            // This subset does not interpret the original reconciliation amount.
        }
    }
    private static String field(Iso8583Codec.Message m,int id){
        byte[] b=m.field(id);return b==null?null:new String(b,StandardCharsets.US_ASCII);
    }
    private static Iso8583Codec.Field n(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,size);}
    private static Iso8583Codec.Field t(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.FIXED,size);}
    private static Iso8583Codec.Field varN(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.LLVAR,size);}
    private static ClearingException bad(String code){return new ClearingException("iso8583_2023_"+code);}
}
