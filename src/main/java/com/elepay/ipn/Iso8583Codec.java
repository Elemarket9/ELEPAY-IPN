package com.elepay.ipn;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.regex.Pattern;

/** Bounded, immutable two-bitmap codec. Encoding is explicitly selected by the participant profile.
 * No financial semantics, card-data authentication, or network certification is implied. */
public final class Iso8583Codec {
    public static final int MAX_MESSAGE_BYTES=8192;
    private static final Pattern MTI=Pattern.compile("[0-9]{3,4}");
    private static final HexFormat HEX=HexFormat.of().withUpperCase();
    public enum Bitmap { BINARY, HEX_ASCII }
    public enum Kind { NUMERIC, PRINTABLE_ASCII, BINARY }
    public enum Length { FIXED, LLVAR, LLLVAR, LLLLVAR }
    public record Field(Kind kind,Length length,int size){
        public Field{
            Objects.requireNonNull(kind);Objects.requireNonNull(length);
            int max=switch(length){case FIXED -> 4096;case LLVAR -> 99;case LLLVAR -> 999;case LLLLVAR -> 9999;};
            if(size<1||size>max)throw bad("invalid_field_definition");
        }
    }
    public static final class Message {
        private final String mti;
        private final Map<Integer,byte[]> fields;
        public Message(String mti,Map<Integer,byte[]> values){
            if(mti==null||!MTI.matcher(mti).matches()||values==null||values.size()>126)throw bad("invalid_message");
            var copy=new TreeMap<Integer,byte[]>();
            int size=0;
            for(var entry:values.entrySet()){
                Integer id=entry.getKey();byte[] value=entry.getValue();
                if(id==null||!validId(id)||value==null||value.length==0||value.length>MAX_MESSAGE_BYTES-size)
                    throw bad("invalid_message");
                size+=value.length;copy.put(id,value.clone());
            }
            this.mti=mti;fields=Collections.unmodifiableMap(copy);
        }
        public String mti(){return mti;}
        public Map<Integer,byte[]> fields(){
            var result=new TreeMap<Integer,byte[]>();fields.forEach((id,v)->result.put(id,v.clone()));return Collections.unmodifiableMap(result);
        }
        public byte[] field(int id){byte[] v=fields.get(id);return v==null?null:v.clone();}
        @Override public String toString(){return "ISO8583[mti="+mti+", fieldCount="+fields.size()+"]";}
    }
    private final Bitmap bitmap;
    private final Map<Integer,Field> definitions;
    private final int maxBytes,mtiWidth;
    public Iso8583Codec(Bitmap bitmap,Map<Integer,Field> definitions,int maxBytes){
        this(bitmap,definitions,maxBytes,4);
    }
    public Iso8583Codec(Bitmap bitmap,Map<Integer,Field> definitions,int maxBytes,int mtiWidth){
        this.bitmap=Objects.requireNonNull(bitmap);
        if(mtiWidth!=3&&mtiWidth!=4)throw bad("invalid_profile");
        this.mtiWidth=mtiWidth;
        if(definitions==null||definitions.isEmpty()||definitions.size()>126||maxBytes<36||maxBytes>MAX_MESSAGE_BYTES)
            throw bad("invalid_profile");
        var copy=new TreeMap<Integer,Field>();
        definitions.forEach((id,f)->{
            if(id==null||!validId(id)||f==null)throw bad("invalid_field_definition");copy.put(id,f);
        });
        this.definitions=Map.copyOf(copy);this.maxBytes=maxBytes;
    }
    /** Encode only representable text. Never replace characters or truncate. */
    public byte[] encodeText(int id,String value){
        Field f=definition(id);
        if(f.kind()==Kind.BINARY)throw bad("invalid_field_definition");
        byte[] encoded=WireValues.ascii(value,f.size(),f.length()==Length.FIXED);
        validate(f,encoded);return encoded;
    }
    public byte[] encode(Message m){
        Objects.requireNonNull(m);
        if(m.mti.length()!=mtiWidth)throw bad("invalid_mti");
        byte[] bits=new byte[m.fields.keySet().stream().anyMatch(i->i>64)?16:8];
        if(bits.length==16)set(bits,1);
        for(var e:m.fields.entrySet()){
            Field f=definition(e.getKey());validate(f,e.getValue());set(bits,e.getKey());
        }
        var out=new ByteArrayOutputStream();
        append(out,m.mti.getBytes(StandardCharsets.US_ASCII));
        append(out,bitmap==Bitmap.BINARY?bits:HEX.formatHex(bits).getBytes(StandardCharsets.US_ASCII));
        for(var e:m.fields.entrySet()){
            Field f=definition(e.getKey());byte[] v=e.getValue();
            if(f.length()!=Length.FIXED){
                int digits=prefixDigits(f.length());
                String number=Integer.toString(v.length);
                append(out,("0".repeat(digits-number.length())+number).getBytes(StandardCharsets.US_ASCII));
            }
            append(out,v);
        }
        return out.toByteArray();
    }
    public Message decode(byte[] raw){
        if(raw==null||raw.length>maxBytes||raw.length<mtiWidth+(bitmap==Bitmap.BINARY?8:16))throw bad("invalid_frame");
        var in=new Cursor(raw.clone());String mti=new String(in.take(mtiWidth),StandardCharsets.US_ASCII);
        if(!MTI.matcher(mti).matches())throw bad("invalid_mti");
        byte[] primary=readBitmap(in),bits=primary;
        if(bit(primary,1)){
            byte[] secondary=readBitmap(in);
            if(bit(secondary,1))throw bad("tertiary_bitmap_unsupported");
            boolean empty=true;for(byte b:secondary)if(b!=0)empty=false;
            if(empty)throw bad("empty_secondary_bitmap");
            bits=Arrays.copyOf(primary,16);System.arraycopy(secondary,0,bits,8,8);
        }
        var values=new TreeMap<Integer,byte[]>();
        for(int i=2;i<=bits.length*8;i++)if(i!=65&&bit(bits,i)){
            Field f=definition(i);int len=f.size();
            if(f.length()!=Length.FIXED){
                int digits=prefixDigits(f.length());len=0;
                for(byte b:in.take(digits)){if(b<'0'||b>'9')throw bad("invalid_length_prefix");len=len*10+b-'0';}
                if(len<1||len>f.size())throw bad("invalid_field_length");
            }
            byte[] v=in.take(len);validate(f,v);values.put(i,v);
        }
        if(in.remaining()!=0)throw bad("trailing_bytes");
        return new Message(mti,values);
    }
    private static int prefixDigits(Length length){
        return switch(length){case LLVAR->2;case LLLVAR->3;case LLLLVAR->4;case FIXED->throw bad("invalid_field_definition");};
    }
    private Field definition(int id){
        Field f=definitions.get(id);if(f==null)throw bad("unsupported_data_element");return f;
    }
    private byte[] readBitmap(Cursor in){
        if(bitmap==Bitmap.BINARY)return in.take(8);
        byte[] raw=in.take(16);
        // Canonical uppercase hexadecimal only; reject ambiguous alternative wire representations.
        for(byte b:raw)if(!((b>='0'&&b<='9')||(b>='A'&&b<='F')))throw bad("invalid_bitmap");
        return HEX.parseHex(new String(raw,StandardCharsets.US_ASCII));
    }
    private static void validate(Field f,byte[] v){
        if(v.length<1||v.length>f.size()||(f.length()==Length.FIXED&&v.length!=f.size()))throw bad("invalid_field_length");
        for(byte b:v)switch(f.kind()){
            case NUMERIC -> {if(b<'0'||b>'9')throw bad("invalid_numeric_field");}
            case PRINTABLE_ASCII -> {if(b<32||b>126)throw bad("invalid_ascii_field");}
            case BINARY -> { /* bytes are opaque */ }
        }
    }
    private void append(ByteArrayOutputStream out,byte[] bytes){
        if(bytes.length>maxBytes-out.size())throw bad("frame_too_large");out.writeBytes(bytes);
    }
    private static boolean validId(int id){return id>=2&&id<=128&&id!=65;}
    private static void set(byte[] bits,int field){int b=field-1;bits[b/8]|=(byte)(0x80>>>(b%8));}
    private static boolean bit(byte[] bits,int field){int b=field-1;return (bits[b/8]&(0x80>>>(b%8)))!=0;}
    private static ClearingException bad(String code){return new ClearingException("iso8583_"+code);}
    private static final class Cursor{
        private final byte[] data;private int pos;
        Cursor(byte[] data){this.data=data;}
        int remaining(){return data.length-pos;}
        byte[] take(int n){
            if(n<0||n>remaining())throw bad("truncated_frame");
            byte[] result=Arrays.copyOfRange(data,pos,pos+n);pos+=n;return result;
        }
    }
}
