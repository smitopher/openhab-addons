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

import static org.junit.jupiter.api.Assertions.*;

import java.io.BufferedReader;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.util.Arrays;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLServerSocket;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.binding.lutron.internal.protocol.leap.LeapPairing.PairingException;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Tests the parts of {@link LeapPairing} that do not need a bridge.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LeapPairingTest {
    private static final String WAITING = """
            {"Header":{"StatusCode":"200 OK","ContentType":"status;plurality=single"},\
            "Body":{"Status":{"Permissions":["Public"]}}}""";
    private static final String PRESSED = """
            {"Header":{"StatusCode":"200 OK","ContentType":"status;plurality=single"},\
            "Body":{"Status":{"Permissions":["Public","PhysicalAccess"]}}}""";
    private static final String SIGNED = """
            {"Header":{"StatusCode":"200 OK","ClientTag":"get-cert","ContentType":"signing-result;plurality=single"},\
            "Body":{"SigningResult":{"Certificate":"cert","RootCertificate":"root"}}}""";

    @Test
    void certificateRequestIsSignedByTheKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();

        byte[] request = LeapPairing.certificateRequest(keyPair, "openHAB");

        // CertificationRequest ::= SEQUENCE { info, algorithm, BIT STRING signature }
        int[] outer = header(request, 0);
        int[] info = header(request, outer[0]);
        int infoEnd = info[0] + info[1];
        int[] algorithm = header(request, infoEnd);
        int[] signature = header(request, algorithm[0] + algorithm[1]);
        assertEquals(request.length, outer[0] + outer[1]);
        assertEquals(0x03, request[algorithm[0] + algorithm[1]]);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(Arrays.copyOfRange(request, outer[0], infoEnd));
        // Skip the unused-bits byte of the BIT STRING
        assertTrue(verifier.verify(Arrays.copyOfRange(request, signature[0] + 1, signature[0] + signature[1])));
        String text = new String(request, StandardCharsets.UTF_8);
        assertTrue(text.contains("openHAB"));
        assertTrue(
                LeapPairing.toPem("CERTIFICATE REQUEST", request).startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"));
    }

    // Returns the offset of the content and its length for the DER element at the offset
    private static int[] header(byte[] der, int offset) {
        int length = der[offset + 1] & 0xFF;
        int start = offset + 2;
        if (length >= 0x80) {
            int bytes = length & 0x7F;
            length = 0;
            for (int i = 0; i < bytes; i++) {
                length = (length << 8) | (der[start + i] & 0xFF);
            }
            start += bytes;
        }
        return new int[] { start, length };
    }

    @Test
    void certificateIsRequestedAfterTheButtonPress() throws Exception {
        StringWriter written = new StringWriter();
        AtomicInteger waiting = new AtomicInteger();
        AtomicInteger pressed = new AtomicInteger();

        JsonObject result = LeapPairing.exchange(reader(WAITING, "", PRESSED, WAITING, SIGNED), written, "the-csr",
                waiting::incrementAndGet, pressed::incrementAndGet);

        assertEquals("cert", result.get("Certificate").getAsString());
        assertEquals("root", result.get("RootCertificate").getAsString());
        assertEquals(1, waiting.get());
        assertEquals(1, pressed.get());
        assertTrue(written.toString().endsWith("\r\n"));
        JsonObject request = JsonParser.parseString(written.toString()).getAsJsonObject();
        assertEquals("/pair", request.getAsJsonObject("Header").get("Url").getAsString());
        assertEquals("get-cert", request.getAsJsonObject("Header").get("ClientTag").getAsString());
        JsonObject parameters = request.getAsJsonObject("Body").getAsJsonObject("Parameters");
        assertEquals("CSR", request.getAsJsonObject("Body").get("CommandType").getAsString());
        assertEquals("the-csr", parameters.get("CSR").getAsString());
        assertEquals("Admin", parameters.get("Role").getAsString());
    }

    @Test
    void nothingIsSentBeforeTheButtonPress() {
        StringWriter written = new StringWriter();

        assertThrows(PairingException.class, () -> LeapPairing.exchange(reader(WAITING), written, "the-csr", () -> {
        }, () -> {
        }));
        assertEquals("", written.toString());
    }

    @Test
    void buttonTimeoutFailsThePairing() {
        BufferedReader timingOut = new BufferedReader(new StringReader("")) {
            @Override
            public String readLine() throws java.io.IOException {
                throw new SocketTimeoutException("Read timed out");
            }
        };

        PairingException e = assertThrows(PairingException.class,
                () -> LeapPairing.exchange(timingOut, new StringWriter(), "the-csr", () -> {
                }, () -> {
                }));
        assertTrue(String.valueOf(e.getMessage()).contains("not pressed"));
    }

    @Test
    void refusedRequestFailsThePairing() {
        String refused = """
                {"Header":{"StatusCode":"400 BadRequest","ClientTag":"get-cert"},"Body":{"Message":"Bad CSR"}}""";

        assertThrows(PairingException.class,
                () -> LeapPairing.exchange(reader(PRESSED, refused), new StringWriter(), "the-csr", () -> {
                }, () -> {
                }));
    }

    @Test
    void resultLoadsAsKeyAndTrustStore() throws Exception {
        char[] password = "secret".toCharArray();

        KeyStore keyStore = LeapPairingFixtures.testResult().toKeyStore(password);

        assertTrue(keyStore.isKeyEntry(LeapPairing.KEY_ALIAS));
        assertTrue(keyStore.isCertificateEntry(LeapPairing.CA_ALIAS));
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).init(keyStore, password);
    }

    @Test
    void pingReturnsTheLeapVersion() throws Exception {
        StringWriter writer = new StringWriter();
        String version = LeapPairing.ping(reader("""
                {"CommuniqueType":"ReadResponse","Header":{"StatusCode":"200 OK","Url":"/server/1/status/ping"},\
                "Body":{"PingResponse":{"LEAPVersion":1.123}}}"""), writer);

        assertEquals("1.123", version);
        JsonObject request = JsonParser.parseString(writer.toString()).getAsJsonObject();
        assertEquals("ReadRequest", request.get("CommuniqueType").getAsString());
        assertEquals("/server/1/status/ping", request.getAsJsonObject("Header").get("Url").getAsString());
        assertTrue(writer.toString().endsWith("\r\n"));
    }

    @Test
    void pingWithoutAnswerFailsThePairing() {
        assertThrows(PairingException.class, () -> LeapPairing.ping(reader(), new StringWriter()));
    }

    @Test
    void verifyPingsOverTlsWithTheNewCertificate() throws Exception {
        LeapPairing.Result result = LeapPairingFixtures.testResult();
        try (SSLServerSocket server = LeapPairingFixtures.leapServer(result, result.ca())) {
            Future<String> request = LeapPairingFixtures.answerPing(server);

            try (LeapPairing pairing = unusedCertificates()) {
                pairing.verify("127.0.0.1", server.getLocalPort(), result);
            }

            assertEquals("/server/1/status/ping", request.get(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void verifyFailsWhenTheBridgeIsNotFromTheCa() throws Exception {
        LeapPairing.Result result = LeapPairingFixtures.testResult();
        try (SSLServerSocket server = LeapPairingFixtures.leapServer(result, result.ca())) {
            LeapPairingFixtures.answerPing(server);
            // Trusting the wrong CA, as with the Caseta CA for a processor
            LeapPairing.Result wrongCa = new LeapPairing.Result(result.key(), result.certificate(),
                    LeapPairingFixtures.testCertificates().lutronRootCa());

            try (LeapPairing pairing = unusedCertificates()) {
                PairingException e = assertThrows(PairingException.class,
                        () -> pairing.verify("127.0.0.1", server.getLocalPort(), wrongCa));
                assertTrue(String.valueOf(e.getMessage()).contains("LEAP connection"));
            }
        }
    }

    @Test
    void keyStoreAcceptsACaThatDidNotSignTheCertificate() throws Exception {
        // On a processor the stored CA is the Lutron root CA, which did not sign the client certificate
        LeapPairing.Result result = LeapPairingFixtures.testResult();
        LeapPairing.Result processor = new LeapPairing.Result(result.key(), result.certificate(),
                LeapPairingFixtures.testCertificates().lutronRootCa());
        char[] password = "secret".toCharArray();

        KeyStore keyStore = processor.toKeyStore(password);

        assertEquals(processor.ca(), keyStore.getCertificate(LeapPairing.CA_ALIAS));
        assertEquals(processor.certificate(), keyStore.getCertificate(LeapPairing.KEY_ALIAS));
    }

    private static LeapPairing unusedCertificates() {
        return new LeapPairing(() -> {
            throw new PairingException("Verifying does not load the pairing certificates");
        });
    }

    private static BufferedReader reader(String... lines) {
        return new BufferedReader(new StringReader(String.join("\n", lines) + "\n"));
    }
}
