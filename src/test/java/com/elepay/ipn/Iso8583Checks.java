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
        edition2023();
        losslessValues();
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
    private static void losslessValues(){
        check(WireValues.minorUnits(new java.math.BigDecimal("10.2500"),2,12).equals("000000001025"),"exact GHS");
        check(WireValues.decimal("000000001025",2,12).equals(new java.math.BigDecimal("10.25")),"exact inverse");
        check(WireValues.minorUnits(new java.math.BigDecimal("9999999999.99"),2,12).equals("999999999999"),"maximum 12 digits");
        wireError(()->WireValues.minorUnits(new java.math.BigDecimal("0.001"),2,12),"wire_amount_precision");
        wireError(()->WireValues.minorUnits(new java.math.BigDecimal("10000000000.00"),2,12),"wire_amount_overflow");
        check(WireValues.instant("2026-12-31T23:59:59-05:00").equals(java.time.Instant.parse("2027-01-01T04:59:59Z")),"year and offset normalization");
        check(WireValues.transmissionTime(WireValues.instant("2026-12-31T23:59:59-05:00")).equals("0101045959"),"DE7 UTC");
        wireError(()->WireValues.instant("2026-12-31T23:59:59"),"wire_timestamp_invalid");
        var codec=new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,Map.of(37,new Iso8583Codec.Field(
                Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.FIXED,12),
                48,new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLLVAR,140)),8192);
        check(Arrays.equals(codec.encodeText(37,"012345678901"),b("012345678901")),"RRN leading zeroes");
        wireError(()->codec.encodeText(37,"0123456789012"),"wire_text_width");
        wireError(()->codec.encodeText(37,"123"),"wire_text_width");
        wireError(()->codec.encodeText(48,"X".repeat(141)),"wire_text_width");
        wireError(()->codec.encodeText(48,"Café"),"wire_text_unrepresentable");
        check(codec.encodeText(48,"X".repeat(140)).length==140,"exact boundary");
        System.out.println("PASS: exact minor-unit conversion, UTC date boundary, fixed and variable text overflow, Unicode rejection");
    }
    private static void wireError(Runnable r,String code){
        try{r.run();throw new AssertionError("accepted "+code);}
        catch(ClearingException e){check(code.equals(e.code()),e.code());}
    }
    private static void edition2023(){
        var c=new Iso8583Edition2023(Iso8583Codec.Bitmap.HEX_ASCII);
        String life="2ABCDEFGHIJKLMNO010000",amount="9362000000001025";
        var original=new Iso8583Codec.Message("200",Map.of(3,b("400000"),4,b(amount),11,b("000000000001"),
            21,b(life),32,b("12345")));
        // Independent bitmap for DE3/4/11/21/32 and exact fixed-field values.
        byte[] literal=b("2003020080100000000400000"+amount+"000000000001"+life+"0512345");
        check(Arrays.equals(literal,c.encode(original)),"2023 literal three-position MTI");
        check(Arrays.equals(literal,c.encode(c.decode(literal))),"2023 canonical decode");
        check(Iso8583Edition2023.amount(amount).decimal().toPlainString().equals("10.25"),"constructed GHS amount");
        expect(()->c.encode(new Iso8583Codec.Message("200",Map.of(4,b("9363000000001025")))),"2023_amount");
        expect(()->c.encode(new Iso8583Codec.Message("200",Map.of(11,b("123456")))),"invalid_field_length");
        expect(()->c.encode(new Iso8583Codec.Message("0200",original.fields())),"2023_mti");
        var legacy=new Iso8583Development(Iso8583Codec.Bitmap.HEX_ASCII).codec();
        expect(()->legacy.encode(original),"invalid_mti");
        var rev=new Iso8583Codec.Message("420",Map.of(3,b("400000"),4,b("9362000000000500"),
            11,b("000000000002"),21,b(life),24,b("401"),25,b("4004"),30,b(amount+"9362000000001025"),32,b("12345")));
        var response=new Iso8583Codec.Message("430",Map.of(11,b("000000000002"),39,b("4000")));
        check(Iso8583Edition2023.messageMatches(rev,response),"same exchange STAN");
        check(!Iso8583Edition2023.messageMatches(original,response),"separate exchange STAN");
        check(Iso8583Edition2023.checkReversalAmount(original,rev).decimal().toPlainString().equals("5.00"),"partial reversal precheck");
        expect(()->Iso8583Edition2023.checkReversalAmount(rev,rev),"2023_reversal_class");
        var wrong=new TreeMap<>(rev.fields());wrong.put(21,b("2ABCDEFGHIJKLMNO020000"));
        expect(()->Iso8583Edition2023.checkReversalAmount(original,new Iso8583Codec.Message("420",wrong)),"2023_lifecycle_mismatch");
        var a=Iso8583Edition2023.lifecycle(life);var d=Iso8583Edition2023.lifecycle("2ABCDEFGHIJKLMNO020000");
        check(!Iso8583Edition2023.sameLifecycle(a,d)&&Iso8583Edition2023.sameAuthorizationGroup(a,d),"split presentment matching scope");
        check(Arrays.equals(c.encode(rev),c.encode(c.decode(c.encode(rev)))),"validated reversal round trip");
        expect(()->c.encode(new Iso8583Codec.Message("999",Map.of(11,b("000000000001")))),"2023_mti");
        expect(()->c.encode(new Iso8583Codec.Message("430",Map.of(39,b("4001")))),"2023_action_code");
        expect(()->c.encode(new Iso8583Codec.Message("210",Map.of(39,b("9001")))),"2023_action_code");
        var wrongFunction=new TreeMap<>(rev.fields());wrongFunction.put(24,b("400"));
        expect(()->Iso8583Edition2023.checkReversalAmount(original,new Iso8583Codec.Message("420",wrongFunction)),"2023_reversal_function");
        var wrongReason=new TreeMap<>(rev.fields());wrongReason.put(25,b("4022"));
        expect(()->c.encode(new Iso8583Codec.Message("420",wrongReason)),"2023_reversal_reason");
        var missing=new TreeMap<>(rev.fields());missing.remove(30);
        expect(()->Iso8583Edition2023.checkReversalAmount(original,new Iso8583Codec.Message("420",missing)),"2023_original_amount");
        var oversized=new TreeMap<>(rev.fields());oversized.put(4,b("9362000000001026"));
        expect(()->Iso8583Edition2023.checkReversalAmount(original,new Iso8583Codec.Message("420",oversized)),"2023_reversal_amount");
        expect(()->Iso8583Edition2023.lifecycle("120000623000000100"),"2023_lifecycle");
        expect(()->c.encode(new Iso8583Codec.Message("200",Map.of(12,b("20260230010101")))),"2023_date");
        var l4=new Iso8583Codec(Iso8583Codec.Bitmap.BINARY,Map.of(48,new Iso8583Codec.Field(
            Iso8583Codec.Kind.BINARY,Iso8583Codec.Length.LLLLVAR,9999)),8192,3);
        byte[] payload=new byte[1234];var m=new Iso8583Codec.Message("800",Map.of(48,payload));
        byte[] frame=l4.encode(m);check(new String(frame,11,4,StandardCharsets.US_ASCII).equals("1234"),"four digit length");
        check(Arrays.equals(frame,l4.encode(l4.decode(frame))),"LLLLVAR round trip");
        expect(()->l4.encode(new Iso8583Codec.Message("800",Map.of(48,new byte[8190]))),"frame_too_large");
        System.out.println("PASS: 2023 annex-derived MTI, amount, STAN, lifecycle, reversal prechecks and LLLLVAR; legacy profile retained");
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
