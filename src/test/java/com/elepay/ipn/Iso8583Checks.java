package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

public final class Iso8583Checks {
    private static final HexFormat HEX=HexFormat.of().withUpperCase();
    private Iso8583Checks(){}
    public static void main(String[] args){
        var ascii=new Iso8583Development(Iso8583Codec.Bitmap.HEX_ASCII).codec();
        var binary=new Iso8583Development(Iso8583Codec.Bitmap.BINARY).codec();
        // Independent literal wire vectors: bits 3,11,41 then bits 7,11,70.
        var a=new Iso8583Codec.Message("0800",Map.of(3,b("000000"),11,b("123456"),41,b("TERM0001")));
        byte[] expected=b("08002020000000800000000000123456TERM0001");
        check(Arrays.equals(expected,ascii.encode(a)),"primary ASCII vector");
        check(Arrays.equals(expected,ascii.encode(ascii.decode(expected))),"primary canonical decode");
        byte[] bin=HEX.parseHex("3038303020200000008000003030303030303132333435365445524D30303031");
        check(Arrays.equals(bin,binary.encode(a)),"primary binary vector");
        var echo=new Iso8583Codec.Message("0800",Map.of(7,b("1205235959"),11,b("123456"),70,b("301")));
        byte[] secondary=b("0800822000000000000004000000000000001205235959123456301");
        check(Arrays.equals(secondary,ascii.encode(echo)),"secondary bitmap literal vector");
        byte[] reply=new Iso8583Development(Iso8583Codec.Bitmap.HEX_ASCII).echo(secondary);
        var response=ascii.decode(reply);
        check(response.mti().equals("0810")&&Arrays.equals(response.field(39),b("00"))&&Arrays.equals(response.field(11),b("123456")),"echo only");
        expect(()->new Iso8583Development(Iso8583Codec.Bitmap.HEX_ASCII).echo(ascii.encode(new Iso8583Codec.Message("0200",Map.of(3,b("000000"))))),"unsupported_operation");
        expect(()->new Iso8583Development(Iso8583Codec.Bitmap.HEX_ASCII).echo(ascii.encode(new Iso8583Codec.Message("0800",Map.of(7,b("1205235959"),11,b("123456"),70,b("001"))))),"unsupported_operation");
        for(int i=0;i<secondary.length;i++){
            byte[] truncated=Arrays.copyOf(secondary,i);expectAny(()->ascii.decode(truncated));
        }
        expect(()->ascii.decode(Arrays.copyOf(secondary,secondary.length+1)),"trailing_bytes");
        expect(()->ascii.decode(b("080080000000000000000000000000000000")),"empty_secondary_bitmap");
        expect(()->ascii.decode(b("080080000000000000008000000000000000")),"tertiary_bitmap_unsupported");
        expect(()->ascii.decode(b("08004000000000000000")),"unsupported_data_element");
        expect(()->ascii.decode(b("0800a000000000000000")),"invalid_bitmap");
        expect(()->ascii.encode(new Iso8583Codec.Message("0800",Map.of(2,b("SYNTHETIC")))),"unsupported_data_element");
        expect(()->ascii.encode(new Iso8583Codec.Message("0800",Map.of(11,b("12X456")))),"invalid_numeric_field");
        expect(()->ascii.encode(new Iso8583Codec.Message("0800",Map.of(41,b("SHORT")))),"invalid_field_length");
        var variable=new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,Map.of(
            48,new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLVAR,30),
            62,new Iso8583Codec.Field(Iso8583Codec.Kind.BINARY,Iso8583Codec.Length.LLLVAR,256),
            128,new Iso8583Codec.Field(Iso8583Codec.Kind.BINARY,Iso8583Codec.Length.FIXED,8)),8192);
        var source=new byte[]{0,1,(byte)255};
        var v=new Iso8583Codec.Message("0800",Map.of(48,b("TEST"),62,source,128,new byte[8]));
        byte[] wire=variable.encode(v);source[0]=77;v.field(62)[1]=77;v.fields().get(62)[2]=77;
        check(Arrays.equals(wire,variable.encode(v)),"defensive copying");
        check(Arrays.equals(wire,variable.encode(variable.decode(wire))),"LLVAR LLLVAR and bit128");
        byte[] broken=wire.clone();broken[20]='X';final byte[] invalidPrefix=broken;expect(()->variable.decode(invalidPrefix),"invalid_length_prefix");
        broken=wire.clone();broken[20]='9';broken[21]='9';final byte[] tooLong=broken;
        expect(()->variable.decode(tooLong),"invalid_field_length");
        expect(()->new Iso8583Codec.Message("0800",Map.of(65,b("X"))),"invalid_message");
        var limited=new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,Map.of(48,new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLLVAR,100)),36);
        expect(()->limited.encode(new Iso8583Codec.Message("0800",Map.of(48,b("X".repeat(40))))),"frame_too_large");
        check(!v.toString().contains("TEST"),"no field values in diagnostic string");
        var random=new Random(8583);
        int valid=0;
        for(int i=0;i<10000;i++){
            byte[] fuzz=new byte[random.nextInt(128)];random.nextBytes(fuzz);
            try{var decoded=variable.decode(fuzz);check(Arrays.equals(fuzz,variable.encode(decoded)),"canonical fuzz frame");valid++;}
            catch(ClearingException rejected){/* expected fail closed */}
        }
        for(int i=0;i<1000;i++){
            var fields=new TreeMap<Integer,byte[]>();
            if(random.nextBoolean())fields.put(48,b("A".repeat(1+random.nextInt(30))));
            if(random.nextBoolean()){byte[] data=new byte[1+random.nextInt(256)];random.nextBytes(data);fields.put(62,data);}
            if(random.nextBoolean()){byte[] data=new byte[8];random.nextBytes(data);fields.put(128,data);}
            byte[] encoded=variable.encode(new Iso8583Codec.Message("0800",fields));
            check(Arrays.equals(encoded,variable.encode(variable.decode(encoded))),"generated round trip");
        }
        System.out.println("PASS: ISO8583 literal ASCII/binary bitmap vectors, echo, length bounds, unsupported fields, defensive copies, 10000 malformed-input probes and 1000 generated round trips; random valid="+valid);
    }
    private static byte[] b(String v){return v.getBytes(StandardCharsets.US_ASCII);}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private static void expect(Runnable action,String code){
        try{action.run();throw new AssertionError("accepted "+code);}
        catch(ClearingException e){check(e.code().equals("iso8583_"+code),e.code());}
    }
    private static void expectAny(Runnable action){
        try{action.run();throw new AssertionError("accepted malformed input");}
        catch(ClearingException expected){/* expected */}
    }
}
