package com.elepay.ipn.kernel;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Participant identifiers and the shape of each participant operation's body. Shared by every module. */
public final class ParticipantProtocol {
    private ParticipantProtocol(){}
    /** The one participant identifier rule. The database enforces the same rule on participants.id (V037). */
    public static final Pattern ID=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
    private static final Pattern ACTOR=ID;
    public static boolean isParticipantId(String value){return value!=null&&ID.matcher(value).matches();}
    /** ISO 20022 operations; their bodies are validated by the ISO profile, not here. */
    public static final Set<String> NATIVE=Set.of("pacs.008","pacs.002","pacs.028","pacs.004","camt.056","camt.029","pain.013","pain.014");
    private static final Set<String> BASE_REVIEW_VERIFICATION_METHODS =
        Set.of("REGISTERED_CONTACT_CALLBACK", "TRUSTED_DEVICE_CONFIRMATION");
    public static boolean isAllowedReviewVerificationMethod(String method) {
        return method != null && (BASE_REVIEW_VERIFICATION_METHODS.contains(method)
            || Settings.identityVerificationMethods().contains(method));
    }
    /** A requested wait: 0 to 99 seconds as written by the caller; the gateway caps it at GATEWAY_WAIT_MAX_SECONDS. */
    public static boolean waitSeconds(String value){return value.matches("0|[1-9][0-9]?");}
    /** Shape only: exact field count and no empty field. The claim gateway authority parses and verifies the content. */
    private static void claimFields(String value,int count){
        String[] fields=value.split("\\|",-1);
        if(fields.length!=count)throw new IllegalArgumentException("claim fields");
        for(String f:fields)if(f.isEmpty())throw new IllegalArgumentException("claim field");
    }
    public static void validateActor(String actor){
        if(actor==null||!ACTOR.matcher(actor).matches())throw new IllegalArgumentException("participant");
    }
    /** Partner claim submissions carry independently signed evidence; the claim gateway authority verifies it. */
    public static final Set<String> CLAIM_SUBMISSIONS=Set.of("ipn.claim.lookup","ipn.claim.redeem","ipn.claim.credit.submit");
    public static void validateBody(String op,byte[] body){
        if(NATIVE.contains(op))return;
        if(body.length>(CLAIM_SUBMISSIONS.contains(op)?ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES:ProtocolLimits.MAX_COMMAND_BYTES))
            throw new IllegalArgumentException("body");
        for(byte b:body)if(b<33||b>126)throw new IllegalArgumentException("body");
        String value=new String(body,StandardCharsets.US_ASCII);
        switch(op){
            case "ipn.cop.status" -> {           // request UUID, optionally "|seconds" to wait for the answer
                String[] parts=value.split("\\|",-1);
                if(parts.length>2||!UUID.fromString(parts[0]).toString().equals(parts[0])||(parts.length==2&&!waitSeconds(parts[1])))
                    throw new IllegalArgumentException("status");
            }
            case "ipn.cop.pending" -> {          // seconds to wait for a lookup; 0 answers at once
                if(!waitSeconds(value))throw new IllegalArgumentException("wait");
            }
            case "ipn.status","ipn.delivery","ipn.finality","ipn.customer.review.status","ipn.settlement.proof","ipn.claim.local.dispatch",
                 "ipn.claim.result","ipn.claim.status","ipn.disputes.get","ipn.disputes.evidence.list" -> {
                if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("uuid");
            }
            case "ipn.disputes.list" -> { // "0" or canonical ISO-8601 instant cursor
                if(!"0".equals(value)){
                    try{if(!java.time.Instant.parse(value).toString().equals(value))throw new IllegalArgumentException("cursor");}
                    catch(java.time.DateTimeException e){throw new IllegalArgumentException("cursor",e);}
                }
            }
            case "ipn.disputes.evidence.submit" -> { // uetr|type|sha256|base64NoteOrDash
                String[] parts=value.split("\\|",-1);
                if(parts.length!=4||!UUID.fromString(parts[0]).toString().equals(parts[0])
                    ||!Set.of("POLICE_REPORT","CUSTOMER_AFFIDAVIT","BENEFICIARY_STATEMENT","TRANSACTION_LOG","FRAUD_ANALYSIS","RETURN_RECEIPT").contains(parts[1])
                    ||!parts[2].matches("[0-9a-f]{64}"))
                    throw new IllegalArgumentException("evidence");
                if(!"-".equals(parts[3])){
                    byte[] noteBytes=Base64.getDecoder().decode(parts[3]);
                    String note=new String(noteBytes,StandardCharsets.UTF_8);
                    if(!java.util.Arrays.equals(noteBytes,note.getBytes(StandardCharsets.UTF_8))||note.length()>ProtocolLimits.MAX_DISPUTE_NOTE_CHARS
                        ||note.codePoints().anyMatch(Character::isISOControl))
                        throw new IllegalArgumentException("evidence note");
                }
            }
            case "ipn.disputes.escalate" -> { // uetr|reason
                String[] parts=value.split("\\|",-1);
                if(parts.length!=2||!UUID.fromString(parts[0]).toString().equals(parts[0])
                    ||!Set.of("SLA_BREACHED","FRAUD_ESCALATION","EVIDENCE_DISPUTED","OPERATOR_REVIEW").contains(parts[1]))
                    throw new IllegalArgumentException("escalation");
            }
            case "ipn.fraud.mark.submit" -> { // target|accountRef|typology|evidenceSha256|relatedUetrOrDash[|targetInstitution]
                String[] parts=value.split("\\|",-1);
                if((parts.length!=5&&parts.length!=6)||!parts[1].matches("[A-Za-z0-9][A-Za-z0-9./-]{0,33}")
                    ||!Set.of("MULE","APP_SCAM","ATO","IDENTITY_THEFT","SYNTHETIC").contains(parts[2])
                    ||!parts[3].matches("[0-9a-f]{64}"))
                    throw new IllegalArgumentException("fraud mark");
                validateActor(parts[0]);
                if(!"-".equals(parts[4])&&!UUID.fromString(parts[4]).toString().equals(parts[4]))
                    throw new IllegalArgumentException("fraud mark uetr");
                if(parts.length==6&&!parts[5].isEmpty())validateActor(parts[5]);
            }
            case "ipn.fraud.mark.retract" -> { // markId|reason
                String[] parts=value.split("\\|",-1);
                if(parts.length!=2||!UUID.fromString(parts[0]).toString().equals(parts[0])
                    ||!Set.of("FALSE_POSITIVE","CUSTOMER_CLEARED","DUPLICATE","SUPERSEDED").contains(parts[1]))
                    throw new IllegalArgumentException("fraud retraction");
            }
            case "ipn.fraud.mark.dispute" -> {
                if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("uuid");
            }
            case "ipn.fraud.mark.query" -> { // target|accountRef[|targetInstitution]
                String[] parts=value.split("\\|",-1);
                if((parts.length!=2&&parts.length!=3)||!parts[1].matches("[A-Za-z0-9][A-Za-z0-9./-]{0,33}"))
                    throw new IllegalArgumentException("fraud query");
                validateActor(parts[0]);
                if(parts.length==3&&!parts[2].isEmpty())validateActor(parts[2]);
            }
            case "ipn.events","ipn.customer.alerts" -> {
                if(!value.matches("0|[1-9][0-9]{0,18}")||Long.parseLong(value)<0)
                    throw new IllegalArgumentException("cursor");
            }
            case "ipn.liquidity.alerts" -> { // cursor, optionally "|seconds" to wait for real-time push alerts
                String[] parts=value.split("\\|",-1);
                if(parts.length>2||!parts[0].matches("0|[1-9][0-9]{0,18}")||Long.parseLong(parts[0])<0
                    ||(parts.length==2&&!waitSeconds(parts[1])))
                    throw new IllegalArgumentException("cursor");
            }
            case "ipn.claim.lookup" -> claimFields(value,ProtocolLimits.CLAIM_LOOKUP_FIELDS);
            case "ipn.claim.redeem" -> claimFields(value,ProtocolLimits.CLAIM_REDEEM_FIELDS);
            case "ipn.claim.credit.submit" -> {
                if(value.startsWith("INTERBANK|"))claimFields(value,ProtocolLimits.CLAIM_INTERBANK_CREDIT_FIELDS);
                else if(value.startsWith("LOCAL|"))claimFields(value,ProtocolLimits.CLAIM_LOCAL_CREDIT_FIELDS);
                else if(value.startsWith("LOCAL_NONCREDIT|"))claimFields(value,ProtocolLimits.CLAIM_LOCAL_NONCREDIT_FIELDS);
                else throw new IllegalArgumentException("credit kind");
            }
            case "ipn.directory","ipn.sponsor.indirect.suspend","ipn.sponsor.indirect.resume" -> validateActor(value);
            case "ipn.liquidity","ipn.liquidity.forecast","ipn.directory.list","ipn.sponsor.indirect.list" -> {
                if(!"0".equals(value))throw new IllegalArgumentException("body");
            }
            case "ipn.sponsor.indirect.limits" -> { // indirectId|perTransferLimit|dailyLimit
                String[] parts=value.split("\\|",-1);
                if(parts.length!=3)throw new IllegalArgumentException("indirect limits");
                validateActor(parts[0]);
                var perTx=Money.parse(parts[1]);var daily=Money.parse(parts[2]);
                if(perTx.compareTo(daily)>0)throw new IllegalArgumentException("indirect limits");
            }
            case "ipn.cop.request" -> { // recipient|account[|targetInstitution]
                String[] parts=value.split("\\|",-1);
                if((parts.length!=2&&parts.length!=3)||!parts[1].matches("[A-Za-z0-9][A-Za-z0-9./-]{0,33}"))throw new IllegalArgumentException("account");
                validateActor(parts[0]);
                if(parts.length==3&&!parts[2].isEmpty())validateActor(parts[2]);
            }
            case "ipn.customer.review" -> {
                String[] fields=value.split("\\|",-1);
                if(fields.length<3||!UUID.fromString(fields[0]).toString().equals(fields[0])
                    ||!Set.of("APPROVE","DENY").contains(fields[1])||!UUID.fromString(fields[2]).toString().equals(fields[2]))
                    throw new IllegalArgumentException("review");
                if("DENY".equals(fields[1])){
                    if(fields.length!=3)throw new IllegalArgumentException("denial");
                }else{
                    if(fields.length!=6||!isAllowedReviewVerificationMethod(fields[3])
                        ||!fields[5].matches("[0-9a-f]{64}"))throw new IllegalArgumentException("confirmation");
                    try{if(!java.time.Instant.parse(fields[4]).toString().equals(fields[4]))throw new IllegalArgumentException("confirmation timestamp");}
                    catch(java.time.DateTimeException e){throw new IllegalArgumentException("confirmation timestamp",e);}
                }
            }
            case "ipn.cop.answer" -> {
                String[] parts=value.split("\\|",-1);
                if(parts.length!=3||!UUID.fromString(parts[0]).toString().equals(parts[0]))throw new IllegalArgumentException("lookup");
                if("FOUND".equals(parts[1])){
                    byte[] bytes=Base64.getDecoder().decode(parts[2]);
                    String name=new String(bytes,StandardCharsets.UTF_8);
                    if(!java.util.Arrays.equals(bytes,name.getBytes(StandardCharsets.UTF_8))||name.isBlank()||
                        name.codePointCount(0,name.length())>140||name.codePoints().anyMatch(Character::isISOControl))
                        throw new IllegalArgumentException("name");
                }else if(!"NOT_FOUND".equals(parts[1])||!"-".equals(parts[2]))throw new IllegalArgumentException("outcome");
            }
            default -> throw new IllegalArgumentException("operation");
        }
    }
}
