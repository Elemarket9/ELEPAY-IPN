package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Explicit synthetic, PAN-free legacy-style profile. No payment processing is exposed. */
public final class Iso8583Development {
    private static final Iso8583Codec.Field N3=n(3),N6=n(6);
    private static final Map<Integer,Iso8583Codec.Field> FIELDS=Map.ofEntries(
        Map.entry(3,N6),Map.entry(4,n(12)),Map.entry(7,n(10)),Map.entry(11,N6),
        Map.entry(37,t(12)),Map.entry(39,t(2)),Map.entry(41,t(8)),Map.entry(49,N3),
        Map.entry(70,N3),Map.entry(90,n(42)));
    private static final Set<Integer> ECHO=Set.of(7,11,70);
    private final Iso8583Codec codec;
    public Iso8583Development(Iso8583Codec.Bitmap bitmap){codec=new Iso8583Codec(bitmap,FIELDS,4096);}
    public Iso8583Codec codec(){return codec;}
    /** Pure echo response only. Caller must authenticate and route; not a socket service. */
    public byte[] echo(byte[] request){
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        var m=codec.decode(request);var fields=m.fields();
        if(!"0800".equals(m.mti())||!fields.keySet().equals(ECHO)||
                !"301".equals(new String(fields.get(70),StandardCharsets.US_ASCII)))
            throw new ClearingException("iso8583_unsupported_operation");
        var response=new TreeMap<>(fields);response.put(39,"00".getBytes(StandardCharsets.US_ASCII));
        return codec.encode(new Iso8583Codec.Message("0810",response));
    }
    private static Iso8583Codec.Field n(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,size);}
    private static Iso8583Codec.Field t(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.FIXED,size);}
}
