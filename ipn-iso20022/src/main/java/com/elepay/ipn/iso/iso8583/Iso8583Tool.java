package com.elepay.ipn.iso.iso8583;

import com.elepay.ipn.iso.IsoProfile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

/**
 * Stateless CLI for translating between ISO 8583 (ASCII bitmap) and XSD-validated ISO 20022 XML.
 * Holds no database credentials or signing keys.
 */
public final class Iso8583Tool {
    private Iso8583Tool() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            usage();
            return;
        }
        var translator = new Iso8583Translator(new IsoProfile());
        switch (args[0]) {
            case "to-iso20022" -> {
                if (args.length < 3 || args.length > 4) { usage(); return; }
                String actor = args[1];
                String raw = Files.readString(Path.of(args[2]), StandardCharsets.US_ASCII).replaceAll("[\\r\\n]+$", "");
                Instant at = args.length == 4 ? Instant.parse(args[3]) : Instant.now();
                var result = translator.toIso20022(raw.getBytes(StandardCharsets.US_ASCII), actor, at);
                System.out.println(result.xml());
            }
            case "to-iso8583" -> {
                if (args.length < 4 || args.length > 5) { usage(); return; }
                String operation = args[1];
                String actor = args[2];
                byte[] xml = Files.readAllBytes(Path.of(args[3]));
                Instant at = args.length == 5 ? Instant.parse(args[4]) : Instant.now();
                var msg = translator.toIso8583(operation, actor, at, xml);
                System.out.println(new String(msg.encode(), StandardCharsets.US_ASCII));
            }
            default -> usage();
        }
    }

    private static void usage() {
        System.err.println("""
                Usage:
                  iso8583-translate to-iso20022 PARTICIPANT ISO8583_FILE [ISO_TIMESTAMP]
                  iso8583-translate to-iso8583  OPERATION   PARTICIPANT ISO20022_XML_FILE [ISO_TIMESTAMP]
                Operations: pacs.008 | pacs.002 | pacs.004 | pacs.028""");
        System.exit(2);
    }
}
