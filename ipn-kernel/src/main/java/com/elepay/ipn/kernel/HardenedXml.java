package com.elepay.ipn.kernel;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Document;
import org.w3c.dom.ls.LSException;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

/** Strict validation against an explicitly supplied, trusted, self-contained XSD.
 * Does not load schemas from messages or the network. */
public final class HardenedXml {
    public static final int MAX_MESSAGE_BYTES=ProtocolLimits.MAX_MESSAGE_BYTES;
    private final Schema schema;

    public HardenedXml(byte[] trustedXsd) throws SAXException {
        if (trustedXsd==null || trustedXsd.length==0 || trustedXsd.length>4*1024*1024)
            throw new IllegalArgumentException("invalid schema size");
        SchemaFactory factory=SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
        factory.setResourceResolver((type,ns,publicId,systemId,base)-> {
            throw new LSException(LSException.PARSE_ERR,"external schema resolution denied");
        });
        schema=factory.newSchema(new StreamSource(new ByteArrayInputStream(trustedXsd.clone())));
    }

    public Document validate(byte[] raw) throws SAXException, IOException, ParserConfigurationException {
        if (raw==null || raw.length==0 || raw.length>MAX_MESSAGE_BYTES)
            throw new SAXException("message size rejected");
        DocumentBuilderFactory f=DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        f.setXIncludeAware(false);
        f.setExpandEntityReferences(false);
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        f.setFeature("http://xml.org/sax/features/external-general-entities",false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities",false);
        f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd",false);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
        f.setAttribute("jdk.xml.maxElementDepth","64");
        f.setSchema(schema);
        var parser=f.newDocumentBuilder();
        parser.setEntityResolver((publicId,systemId)-> { throw new SAXException("external entity denied"); });
        parser.setErrorHandler(new DefaultHandler() {
            @Override public void warning(SAXParseException e) throws SAXException { throw e; }
            @Override public void error(SAXParseException e) throws SAXException { throw e; }
            @Override public void fatalError(SAXParseException e) throws SAXException { throw e; }
        });
        Document doc;
        try{doc=parser.parse(new ByteArrayInputStream(raw.clone()));}
        catch(IOException e){throw new SAXException("invalid XML byte encoding",e);}
        if (doc.getElementsByTagNameNS("http://www.w3.org/2001/XInclude","*").getLength()!=0)
            throw new SAXException("XInclude forbidden");
        return doc;
    }
}
