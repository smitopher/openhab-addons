/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.lutron.internal.protocol.leap;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

/**
 * Pairs openHAB with a LEAP bridge or processor, as pylutron-caseta's {@code pairing.py} does.
 * <p>
 * The binding generates a key pair and sends a certificate signing request to the bridge on port 8083. The bridge
 * accepts the connection only from a client that presents the Lutron pairing certificate, which
 * {@link LeapPairingCertificates} supplies. After the user presses the button on the bridge, the bridge signs the
 * request and returns the client certificate and its CA. Like pylutron-caseta, the binding then checks that the bridge
 * accepts the new certificate for LEAP, with a ping on the LEAP port.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class LeapPairing implements Closeable {
    public static final int PAIRING_PORT = 8083;
    public static final Duration BUTTON_TIMEOUT = Duration.ofMinutes(3);
    static final Duration SOCKET_TIMEOUT = Duration.ofSeconds(10);
    // Name of the certificate, which the Lutron app may show in its list of integrations
    static final String CLIENT_NAME = "openHAB";
    static final String CLIENT_TAG = "get-cert";

    /** Key store alias of the client key and certificate */
    public static final String KEY_ALIAS = "lutron";
    /** Key store alias of the CA that signed the bridge's certificate */
    public static final String CA_ALIAS = "lutron-ca";

    private final Logger logger = LoggerFactory.getLogger(LeapPairing.class);

    private final CertificateSource certificateSource;
    private volatile @Nullable SSLSocket socket;
    private volatile boolean closed;

    /**
     * Supplies the Lutron pairing certificates. Pairing calls it from its own thread, so it may download them.
     */
    @FunctionalInterface
    public interface CertificateSource {
        LeapPairingCertificates load() throws PairingException;
    }

    public LeapPairing(CertificateSource certificateSource) {
        this.certificateSource = certificateSource;
    }

    /**
     * The client key and certificate that the bridge signed, and the CA to trust for the bridge's certificate.
     */
    public record Result(PrivateKey key, X509Certificate certificate, X509Certificate ca) {
        /**
         * Returns a PKCS12 key store that the leapbridge Thing can load.
         * <p>
         * The key entry holds only the client certificate, as pylutron-caseta presents it. On a processor the CA is
         * the Lutron root CA, which did not sign the client certificate, so it cannot be part of the chain.
         */
        public KeyStore toKeyStore(char[] password) throws GeneralSecurityException, IOException {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry(KEY_ALIAS, key, password, new X509Certificate[] { certificate });
            keyStore.setCertificateEntry(CA_ALIAS, ca);
            return keyStore;
        }
    }

    /**
     * The bridge refused the connection or the request, or the user did not press the button in time.
     */
    public static class PairingException extends Exception {
        private static final long serialVersionUID = 1L;

        public PairingException(String message) {
            super(message);
        }

        public PairingException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Pairs with the bridge. This blocks until the user presses the button on the bridge, for up to
     * {@link #BUTTON_TIMEOUT}, so call it from a thread that may block.
     *
     * @param host address of the bridge
     * @param leapPort LEAP port of the bridge, on which pairing checks the new certificate
     * @param waitingForButton called once the bridge waits for the button press
     */
    public Result pair(String host, int leapPort, Runnable waitingForButton) throws PairingException, IOException {
        KeyPair keyPair;
        String csr;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            keyPair = generator.generateKeyPair();
            csr = toPem("CERTIFICATE REQUEST", certificateRequest(keyPair, CLIENT_NAME));
        } catch (GeneralSecurityException e) {
            throw new PairingException("Unable to generate a key pair", e);
        }

        LeapPairingCertificates certificates = certificateSource.load();
        X509Certificate lapCa = certificates.lapCa();
        X509Certificate rootCa = certificates.lutronRootCa();
        JsonObject signingResult;
        X509Certificate ca;
        try {
            signingResult = requestCertificate(host, csr, certificates, List.of(lapCa), waitingForButton);
            ca = readCertificate(signingResult, "RootCertificate");
        } catch (SSLHandshakeException e) {
            if (!isCertificatePathError(e)) {
                throw e;
            }
            // RadioRA 3 and HomeWorks QSX processors present a certificate from the Lutron root CA. Like
            // pylutron-caseta, trust that CA too and use it rather than the root certificate the processor returns.
            logger.debug("The bridge certificate is not from the Caseta CA, trying the Lutron root CA");
            signingResult = requestCertificate(host, csr, certificates, List.of(lapCa, rootCa), waitingForButton);
            ca = rootCa;
        }
        X509Certificate certificate = readCertificate(signingResult, "Certificate");
        Result result = new Result(keyPair.getPrivate(), certificate, ca);
        verify(host, leapPort, result);
        return result;
    }

    /**
     * Connects to the LEAP port with the new certificate and sends a ping, as pylutron-caseta does after pairing. A
     * wrong CA, such as the Caseta CA for a processor, fails here rather than on the first connection.
     */
    void verify(String host, int port, Result result) throws PairingException, IOException {
        SSLContext context;
        try {
            context = sslContext(result.key(), new X509Certificate[] { result.certificate() }, List.of(result.ca()));
        } catch (GeneralSecurityException e) {
            throw new PairingException("Unable to load the new certificate", e);
        }
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            this.socket = socket;
            if (closed) {
                throw new PairingException("Pairing was stopped");
            }
            socket.connect(new InetSocketAddress(host, port), (int) SOCKET_TIMEOUT.toMillis());
            socket.setSoTimeout((int) SOCKET_TIMEOUT.toMillis());
            socket.startHandshake();
            String version = ping(
                    new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)),
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
            logger.debug("The bridge at {} accepted the new certificate, LEAP version {}", host, version);
        } catch (IOException e) {
            if (closed) {
                throw new PairingException("Pairing was stopped", e);
            }
            throw new PairingException(
                    "The bridge signed the certificate, but the LEAP connection on port " + port + " failed", e);
        } finally {
            this.socket = null;
        }
    }

    /**
     * Sends a LEAP ping and waits for its answer.
     *
     * @return the LEAP version that the bridge reports, or "unknown"
     */
    static String ping(BufferedReader reader, Writer writer) throws PairingException, IOException {
        writer.write("{\"CommuniqueType\":\"ReadRequest\",\"Header\":{\"Url\":\"/server/1/status/ping\"}}\r\n");
        writer.flush();
        try {
            while (true) {
                JsonObject message = readMessage(reader);
                if ("ReadResponse".equals(string(message, "CommuniqueType"))) {
                    JsonElement body = message.get("Body");
                    JsonElement response = body != null && body.isJsonObject()
                            ? body.getAsJsonObject().get("PingResponse")
                            : null;
                    String version = response != null && response.isJsonObject()
                            ? string(response.getAsJsonObject(), "LEAPVersion")
                            : null;
                    return version == null ? "unknown" : version;
                }
            }
        } catch (SocketTimeoutException e) {
            throw new PairingException("The bridge did not answer the ping with the new certificate", e);
        }
    }

    /**
     * Stops a pairing in progress. {@link #pair} then fails.
     */
    @Override
    public void close() {
        closed = true;
        SSLSocket socket = this.socket;
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException e) {
                logger.debug("Error closing pairing socket: {}", e.getMessage());
            }
        }
    }

    private JsonObject requestCertificate(String host, String csr, LeapPairingCertificates certificates,
            List<X509Certificate> trusted, Runnable waitingForButton) throws PairingException, IOException {
        SSLContext context;
        try {
            context = pairingContext(certificates, trusted);
        } catch (GeneralSecurityException e) {
            throw new PairingException("Unable to load the pairing certificate", e);
        }
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            this.socket = socket;
            if (closed) {
                throw new PairingException("Pairing was stopped");
            }
            socket.connect(new InetSocketAddress(host, PAIRING_PORT), (int) SOCKET_TIMEOUT.toMillis());
            socket.setSoTimeout((int) SOCKET_TIMEOUT.toMillis());
            socket.startHandshake();
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            Writer writer = new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8);
            return exchange(reader, writer, csr, () -> {
                try {
                    socket.setSoTimeout((int) BUTTON_TIMEOUT.toMillis());
                } catch (IOException e) {
                    logger.debug("Unable to set the button timeout: {}", e.getMessage());
                }
                waitingForButton.run();
            }, () -> {
                try {
                    socket.setSoTimeout((int) SOCKET_TIMEOUT.toMillis());
                } catch (IOException e) {
                    logger.debug("Unable to set the socket timeout: {}", e.getMessage());
                }
            });
        } catch (SSLHandshakeException e) {
            throw e;
        } catch (IOException e) {
            if (closed) {
                throw new PairingException("Pairing was stopped", e);
            }
            throw e;
        } finally {
            this.socket = null;
        }
    }

    /**
     * Waits for the button press and then requests the signed certificate.
     *
     * @return the SigningResult body of the bridge's answer
     */
    static JsonObject exchange(BufferedReader reader, Writer writer, String csr, Runnable waitingForButton,
            Runnable buttonPressed) throws PairingException, IOException {
        waitingForButton.run();
        try {
            while (!isPhysicalAccess(readMessage(reader))) {
                // The bridge sends other status messages before the button is pressed
            }
        } catch (SocketTimeoutException e) {
            throw new PairingException("The button on the bridge was not pressed in time", e);
        }
        buttonPressed.run();

        JsonObject parameters = new JsonObject();
        parameters.addProperty("CSR", csr);
        parameters.addProperty("DisplayName", CLIENT_NAME);
        parameters.addProperty("DeviceUID", "000000000000");
        parameters.addProperty("Role", "Admin");
        JsonObject body = new JsonObject();
        body.addProperty("CommandType", "CSR");
        body.add("Parameters", parameters);
        JsonObject header = new JsonObject();
        header.addProperty("RequestType", "Execute");
        header.addProperty("Url", "/pair");
        header.addProperty("ClientTag", CLIENT_TAG);
        JsonObject request = new JsonObject();
        request.add("Header", header);
        request.add("Body", body);
        writer.write(request + "\r\n");
        writer.flush();

        try {
            while (true) {
                JsonObject message = readMessage(reader);
                if (CLIENT_TAG.equals(string(message.getAsJsonObject("Header"), "ClientTag"))) {
                    JsonObject answer = message.getAsJsonObject("Body");
                    JsonObject result = answer == null ? null : answer.getAsJsonObject("SigningResult");
                    if (result == null) {
                        throw new PairingException("The bridge did not sign the certificate request: " + message);
                    }
                    return result;
                }
            }
        } catch (SocketTimeoutException e) {
            throw new PairingException("The bridge did not answer the certificate request", e);
        } catch (ClassCastException e) {
            throw new PairingException("Unexpected answer to the certificate request", e);
        }
    }

    private static JsonObject readMessage(BufferedReader reader) throws IOException, PairingException {
        while (true) {
            String line = reader.readLine();
            if (line == null) {
                throw new PairingException("The bridge closed the pairing connection");
            }
            if (line.isBlank()) {
                continue;
            }
            try {
                JsonElement element = JsonParser.parseString(line);
                if (element.isJsonObject()) {
                    return element.getAsJsonObject();
                }
            } catch (JsonParseException e) {
                throw new PairingException("Unreadable message from the bridge", e);
            }
        }
    }

    private static boolean isPhysicalAccess(JsonObject message) {
        JsonElement header = message.get("Header");
        JsonElement body = message.get("Body");
        if (header == null || !header.isJsonObject() || body == null || !body.isJsonObject()) {
            return false;
        }
        String contentType = string(header.getAsJsonObject(), "ContentType");
        JsonElement status = body.getAsJsonObject().get("Status");
        if (contentType == null || !contentType.startsWith("status;") || status == null || !status.isJsonObject()) {
            return false;
        }
        JsonElement permissions = status.getAsJsonObject().get("Permissions");
        if (permissions == null || !permissions.isJsonArray()) {
            return false;
        }
        for (JsonElement permission : (JsonArray) permissions) {
            if (permission.isJsonPrimitive() && "PhysicalAccess".equals(permission.getAsString())) {
                return true;
            }
        }
        return false;
    }

    private static @Nullable String string(@Nullable JsonObject object, String member) {
        JsonElement element = object == null ? null : object.get(member);
        return element != null && element.isJsonPrimitive() ? element.getAsString() : null;
    }

    private static boolean isCertificatePathError(Throwable e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof CertPathValidatorException || cause instanceof CertificateException) {
                return true;
            }
        }
        return false;
    }

    private SSLContext pairingContext(LeapPairingCertificates certificates, List<X509Certificate> trusted)
            throws GeneralSecurityException, IOException {
        return sslContext(certificates.lapKey(), new X509Certificate[] { certificates.lapCertificate() }, trusted);
    }

    private static SSLContext sslContext(PrivateKey key, X509Certificate[] chain, List<X509Certificate> trusted)
            throws GeneralSecurityException, IOException {
        char[] password = new char[0];
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("client", key, password, chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, password);

        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        for (int i = 0; i < trusted.size(); i++) {
            trust.setCertificateEntry("ca" + i, trusted.get(i));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);

        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return context;
    }

    private static X509Certificate readCertificate(JsonObject signingResult, String member) throws PairingException {
        String pem = string(signingResult, member);
        if (pem == null) {
            throw new PairingException("The bridge returned no " + member);
        }
        try {
            return LeapPairingCertificates.parseCertificate(pem);
        } catch (CertificateException e) {
            throw new PairingException("The bridge returned an unreadable " + member, e);
        }
    }

    // DER encodings of the object identifiers that a certificate request needs
    private static final byte[] SHA256_WITH_RSA = { 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D,
            0x01, 0x01, 0x0B };
    private static final byte[] COMMON_NAME = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    private static final byte[] NULL = { 0x05, 0x00 };

    /**
     * Builds a PKCS#10 certificate request in DER form. The JDK has no public API for this, and a hand-built request
     * keeps the binding free of a BouncyCastle dependency.
     */
    static byte[] certificateRequest(KeyPair keyPair, String commonName) throws GeneralSecurityException {
        byte[] name = sequence(
                tlv(0x31, sequence(concat(COMMON_NAME, tlv(0x0C, commonName.getBytes(StandardCharsets.UTF_8))))));
        byte[] info = sequence(concat(new byte[] { 0x02, 0x01, 0x00 }, name, keyPair.getPublic().getEncoded(),
                new byte[] { (byte) 0xA0, 0x00 }));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(keyPair.getPrivate());
        signature.update(info);
        byte[] signed = signature.sign();
        return sequence(
                concat(info, sequence(concat(SHA256_WITH_RSA, NULL)), tlv(0x03, concat(new byte[] { 0 }, signed))));
    }

    private static byte[] sequence(byte[] content) {
        return tlv(0x30, content);
    }

    static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else {
            int bytes = length > 0xFFFF ? 3 : length > 0xFF ? 2 : 1;
            out.write(0x80 | bytes);
            for (int i = bytes - 1; i >= 0; i--) {
                out.write(length >> (8 * i));
            }
        }
        out.writeBytes(content);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    static String toPem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }
}
