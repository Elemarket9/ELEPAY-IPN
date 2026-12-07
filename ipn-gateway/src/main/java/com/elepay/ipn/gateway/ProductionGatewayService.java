package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.Map;

/**
 * Production participant gateway: the same mutual-TLS 1.3 listener, request handling and isolation as the
 * development gateway, bound to a real interface (IPN_GATEWAY_BIND=host:port).
 *
 * Refuses to start unless IPN_ENV=production and the environment has no development-only component
 * ({@link RuntimeMode#productionProblems}): response signing must use a hardware token (pkcs11), no software key
 * files may be configured, and every database URL must verify the server certificate. The gateway login must
 * pass the same isolation check as in development. The development loopback gateway is unchanged.
 */
public final class ProductionGatewayService {
    private ProductionGatewayService(){}

    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("Usage: gateway-production PARTICIPANT   (bind address from IPN_GATEWAY_BIND)");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        var bind=bindAddress(System.getenv());
        if(!RuntimeMode.tokenBackend(NativeParticipantService.required("IPN_RESPONSE_BACKEND")))
            throw new IllegalStateException("production response signing requires IPN_RESPONSE_BACKEND=pkcs11 or provider");
        NativeParticipantService.runGateway(actor,bind);
    }

    /**
     * IPN_GATEWAY_BIND as host:port (IPv6 as [addr]:port). The host must be a literal address of a real
     * interface: loopback would mean something else terminates TLS, so the client certificate never reaches this
     * gateway; the wildcard address would expose the listener on every interface.
     */
    public static InetSocketAddress bindAddress(Map<String,String> env){
        String value=env.get("IPN_GATEWAY_BIND");
        if(value==null||value.isBlank())throw new IllegalStateException("production requires IPN_GATEWAY_BIND=host:port");
        var m=java.util.regex.Pattern.compile("^(\\[[0-9a-fA-F:.]+\\]|[0-9.]+):(\\d{1,5})$").matcher(value);
        if(!m.matches())throw new IllegalStateException("IPN_GATEWAY_BIND must be a literal address and port, e.g. 10.0.0.5:8443");
        String host=m.group(1).startsWith("[")?m.group(1).substring(1,m.group(1).length()-1):m.group(1);
        int port=Integer.parseInt(m.group(2));
        if(port<1||port>65535)throw new IllegalStateException("IPN_GATEWAY_BIND port out of range");
        InetAddress address;
        try{address=InetAddress.getByName(host);}catch(UnknownHostException e){throw new IllegalStateException("IPN_GATEWAY_BIND address invalid");}
        if(address.isLoopbackAddress())throw new IllegalStateException("IPN_GATEWAY_BIND must not be loopback in production: TLS must terminate in this gateway");
        if(address.isAnyLocalAddress())throw new IllegalStateException("IPN_GATEWAY_BIND must name one interface, not the wildcard address");
        return new InetSocketAddress(address,port);
    }
}
