package com.elepay.ipn;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/** Exact wire primitives; no assumptions about bilateral field mappings. */
public final class WireValues {
    private static final DateTimeFormatter DE7=DateTimeFormatter.ofPattern("MMddHHmmss",Locale.ROOT).withZone(ZoneOffset.UTC);
    private WireValues(){}
    public static String minorUnits(BigDecimal amount,int exponent,int width){
        if(amount==null||amount.signum()<0||exponent<0||exponent>9||width<1||width>32)
            throw new ClearingException("wire_amount_invalid");
        if(amount.signum()!=0 && (long)amount.precision()-amount.scale()+exponent>width)
            throw new ClearingException("wire_amount_overflow");
        String digits;
        try{digits=amount.movePointRight(exponent).setScale(0,RoundingMode.UNNECESSARY).toPlainString();}
        catch(ArithmeticException e){throw new ClearingException("wire_amount_precision");}
        if(digits.length()>width)throw new ClearingException("wire_amount_overflow");
        return "0".repeat(width-digits.length())+digits;
    }
    public static BigDecimal decimal(String digits,int exponent,int width){
        if(digits==null||width<1||width>32||digits.length()!=width||!digits.matches("[0-9]+")||exponent<0||exponent>9)
            throw new ClearingException("wire_amount_invalid");
        return new BigDecimal(digits).movePointLeft(exponent);
    }
    public static byte[] ascii(String value,int maxBytes,boolean fixed){
        if(value==null||maxBytes<1||maxBytes>9999||value.isEmpty())
            throw new ClearingException("wire_text_invalid");
        if(value.length()>maxBytes||(fixed&&value.length()!=maxBytes))
            throw new ClearingException("wire_text_width");
        for(int i=0;i<value.length();i++)if(value.charAt(i)<32||value.charAt(i)>126)
            throw new ClearingException("wire_text_unrepresentable");
        return value.getBytes(StandardCharsets.US_ASCII);
    }
    public static Instant instant(String timestamp){
        try{return OffsetDateTime.parse(timestamp).toInstant();}
        catch(java.time.DateTimeException|NullPointerException e){throw new ClearingException("wire_timestamp_invalid");}
    }
    /** DE7 omits year and subsecond precision; retain the complete source instant separately. */
    public static String transmissionTime(Instant trustedInstant){
        if(trustedInstant==null)throw new ClearingException("wire_timestamp_invalid");
        return DE7.format(trustedInstant);
    }
}
