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
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Future;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.TrustManagerFactory;

import org.eclipse.jdt.annotation.NonNullByDefault;

import com.google.gson.JsonParser;

/**
 * Test pairing certificates in the format of pylutron-caseta's {@code assets.py}. openssl made them for these tests,
 * so they are not Lutron's.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class LeapPairingFixtures {
    static final Map<String, String> TEST_FINGERPRINTS = Map.of( //
            LeapPairingCertificates.LAP_CA, "1d5f07354ee775d9bfb666eaea06d207de6b74a00b5d8f3bb40dc7d5f2031b14", //
            LeapPairingCertificates.LAP_CERT, "8fffe2da11e2b953368c2f80aa5383c2676fdf6c9bce5874e5f49ce41222aa16", //
            LeapPairingCertificates.LAP_KEY, "fd8ea3068ae15efd53d54266426f85ea618f47b8fef13a11bcd92272d5264266", //
            LeapPairingCertificates.LUTRON_ROOT_CA, "bd99ef10b9a6fa3dc7cf908d11489935929ba75e7577ba512c4e58e48b7d96d4");

    static String testAssets() throws IOException {
        try (InputStream in = LeapPairingFixtures.class.getResourceAsStream("/leap/test-assets.py")) {
            if (in == null) {
                throw new IOException("Missing /leap/test-assets.py");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static LeapPairingCertificates testCertificates() throws Exception {
        return LeapPairingCertificates.fromAssets(testAssets(), TEST_FINGERPRINTS);
    }

    /**
     * Returns a pairing result that uses the test client key and certificate.
     */
    public static LeapPairing.Result testResult() throws Exception {
        LeapPairingCertificates certificates = testCertificates();
        return new LeapPairing.Result(certificates.lapKey(), certificates.lapCertificate(), certificates.lapCa());
    }

    /**
     * Starts a TLS server on a free local port that presents the result's certificate as the bridge certificate and
     * requires a client certificate from the given CA.
     */
    static SSLServerSocket leapServer(LeapPairing.Result bridge, X509Certificate clientCa) throws Exception {
        char[] password = new char[0];
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("bridge", bridge.key(), password, new X509Certificate[] { bridge.certificate(), bridge.ca() });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, password);
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", clientCa);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 1,
                InetAddress.getLoopbackAddress());
        server.setNeedClientAuth(true);
        server.setSoTimeout(10_000);
        return server;
    }

    /**
     * Answers one LEAP ping on the server and returns the URL that the client requested.
     */
    static Future<String> answerPing(SSLServerSocket server) {
        CompletableFuture<String> request = new CompletableFuture<>();
        Thread thread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(10_000);
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                String line = reader.readLine();
                Writer writer = new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8);
                writer.write(
                        "{\"CommuniqueType\":\"ReadResponse\",\"Body\":{\"PingResponse\":{\"LEAPVersion\":1.1}}}\r\n");
                writer.flush();
                request.complete(JsonParser.parseString(line).getAsJsonObject().getAsJsonObject("Header").get("Url")
                        .getAsString());
            } catch (Exception e) {
                request.completeExceptionally(e);
            }
        }, "test-leap-server");
        thread.setDaemon(true);
        thread.start();
        return request;
    }
}
