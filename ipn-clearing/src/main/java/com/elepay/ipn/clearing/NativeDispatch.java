package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ParticipantProtocol;

import java.io.IOException;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;

/** Durable at-least-once native dispatch. The existing atomic processor owns financial idempotency. */
public final class NativeDispatch {
    private final DataSource source;
    private final IsoClearingProcessor processor;
    public NativeDispatch(DataSource source,IsoProfile profile){
        this.source=Objects.requireNonNull(source);
        this.processor=new IsoClearingProcessor(source,profile);
    }
    /** One bounded claim. A crash or transient failure leaves a lease that expires in PostgreSQL. */
    public boolean runOnce(String actor)throws SQLException,IOException,ParserConfigurationException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        ParticipantProtocol.validateActor(actor);
        UUID request;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT claim_native_dispatch(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){r.next();request=r.getObject(1,UUID.class);}
        }
        if(request==null)return false;
        processor.process(actor,request);
        return true;
    }
}
