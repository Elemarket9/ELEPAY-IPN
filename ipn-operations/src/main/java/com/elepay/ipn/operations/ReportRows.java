package com.elepay.ipn.operations;

import java.math.BigDecimal;
import java.time.*;
import java.util.*;

/** Presentation serialization of existing report results. Every number is a decimal string, never a double. */
final class ReportRows {
    private ReportRows(){}
    private static final Map<String,List<String>> COLUMNS=Map.of(
        "daily-statistics",List.of("day","submitted","settled","rejected","in_flight","settled_value","median_settle_ms","p95_settle_ms","participants_active"),
        "fee-schedule",List.of("key","value","unit","min_value","max_value"),
        "fee-statement",List.of("participant","day","payments","fees"),
        "tiered-participation",List.of("sponsor","active_indirect","ended_indirect"));
    static boolean supports(String operation){return COLUMNS.containsKey(operation);}
    static String encode(String operation,List<?> source){
        var cols=Objects.requireNonNull(COLUMNS.get(operation));var rows=new StringJoiner(",","[","]");
        for(Object item:source){
            if(!(item instanceof Map<?,?> row)||!row.keySet().equals(Set.copyOf(cols)))throw new IllegalArgumentException("unexpected report columns");
            var cells=new StringJoiner(",","[","]");for(String col:cols)cells.add(cell(row.get(col)));rows.add(cells.toString());
        }
        return "{\"schema\":\"ipn-structured-report-v1\",\"operation\":\""+operation+"\",\"asOf\":\""+Instant.now()+
            "\",\"columns\":["+String.join(",",cols.stream().map(v->"\""+v+"\"").toList())+"],\"rows\":"+rows+"}";
    }
    private static String cell(Object value){
        if(value==null)return "null";
        String s=switch(value){
            case BigDecimal n -> n.toPlainString();
            case Long n -> n.toString();
            case Integer n -> n.toString();
            case LocalDate day -> day.toString();
            case java.sql.Date day -> day.toLocalDate().toString();
            case String text -> text;
            default -> throw new IllegalArgumentException("unexpected report type");
        };
        if(!s.matches("[A-Za-z0-9_.:-]{1,128}"))throw new IllegalArgumentException("unexpected report value");
        return "\""+s+"\"";
    }
    static List<Map<String,Object>> tiered(java.sql.Connection c)throws java.sql.SQLException{
        try(var p=c.prepareStatement("SELECT * FROM tiered_participation_report()");var r=p.executeQuery()){
            var out=new ArrayList<Map<String,Object>>();
            while(r.next())out.add(Map.of("sponsor",r.getString(1),"active_indirect",r.getLong(2),"ended_indirect",r.getLong(3)));
            return out;
        }
    }
}
