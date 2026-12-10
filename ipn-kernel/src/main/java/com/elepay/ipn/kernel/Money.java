package com.elepay.ipn.kernel;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;

/** Settlement currency money at the switch's fixed scale, never rounded. */
public final class Money {
    private Money() {}
    private static final Pattern DECIMAL = Pattern.compile("[0-9]{1,16}(?:\\.[0-9]{1,4})?");

    public static BigDecimal parse(String input) {
        BigDecimal exact = parseNonNegative(input);
        if (exact.signum() <= 0) throw new ClearingException("invalid_amount");
        return exact;
    }

    public static BigDecimal parseNonNegative(String input) {
        if (input == null || !DECIMAL.matcher(input).matches()) throw new ClearingException("invalid_amount");
        BigDecimal exact = new BigDecimal(input);
        if (exact.signum() < 0) throw new ClearingException("invalid_amount");
        return exact.setScale(4, RoundingMode.UNNECESSARY);
    }
}
