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
package org.openhab.secrets.openbao.internal;

import static org.junit.jupiter.api.Assertions.*;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.transport.HttpClientTransportOverHTTP;
import org.eclipse.jetty.io.ClientConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.secrets.openbao.internal.EmbeddedKeyTest.MemoryStorage;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

/**
 * Tests that openHAB talks only to the server that has the certificate of its {@link ServerIdentity}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class ServerIdentityTest {

    /**
     * @return a started client that trusts only the certificate of the identity
     */
    static HttpClient client(ServerIdentity identity) throws Exception {
        ClientConnector connector = new ClientConnector();
        connector.setSslContextFactory(identity.clientSslContextFactory());
        HttpClient client = new HttpClient(new HttpClientTransportOverHTTP(connector));
        client.start();
        return client;
    }

    /**
     * Counts the requests that reach a server with the key and certificate that an identity wrote for OpenBao.
     */
    private static HttpsServer server(ServerIdentity identity, Path folder, AtomicInteger requests) throws Exception {
        Path keyFile = folder.resolve("server.key");
        Path certificateFile = folder.resolve("server.crt");
        identity.writeKey(keyFile);
        identity.writeCertificate(certificateFile);
        String key = Files.readString(keyFile).replaceAll("-----[A-Z ]+-----", "");
        Certificate certificate;
        try (var in = Files.newInputStream(certificateFile)) {
            certificate = CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("server",
                KeyFactory.getInstance("EC")
                        .generatePrivate(new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(key))),
                new char[0], new Certificate[] { certificate });
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keyStore, new char[0]);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers.getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    @Test
    void fingerprintHasTheFormatOfBrowsers() throws Exception {
        String fingerprint = ServerIdentity.create().fingerprint();
        assertTrue(fingerprint.matches("[0-9A-F]{2}(:[0-9A-F]{2}){31}"), fingerprint);
        assertNotEquals(fingerprint, ServerIdentity.create().fingerprint());
    }

    @Test
    void clientAcceptsOnlyItsOwnServer(@TempDir Path folder) throws Exception {
        ServerIdentity own = ServerIdentity.create();
        AtomicInteger requests = new AtomicInteger();
        HttpsServer server = server(own, folder, requests);
        HttpClient trusted = client(own);
        HttpClient other = client(ServerIdentity.create());
        try {
            String port = ":" + server.getAddress().getPort() + "/";
            assertEquals(200, trusted.GET("https://127.0.0.1" + port).getStatus());
            assertEquals(1, requests.get());
            assertThrows(ExecutionException.class, () -> other.GET("https://127.0.0.1" + port));
            assertEquals(1, requests.get());
        } finally {
            trusted.stop();
            other.stop();
            server.stop(0);
        }
    }

    @Test
    void foreignServerReceivesNothing(@TempDir Path folder) throws Exception {
        AtomicInteger requests = new AtomicInteger();
        AtomicInteger answers = new AtomicInteger();
        HttpsServer foreign = server(ServerIdentity.create(), folder, requests);
        HttpClient client = client(ServerIdentity.create());
        try {
            OpenBaoConfiguration config = new OpenBaoConfiguration();
            config.port = foreign.getAddress().getPort();
            EmbeddedOpenBao openBao = new EmbeddedOpenBao(folder, OpenBaoSettings.embedded(config), client,
                    new SteppingClock());
            EmbeddedKey key = EmbeddedKey.load(new MemoryStorage(true));

            OpenBaoException e = assertThrows(OpenBaoException.class,
                    () -> openBao.open(key, () -> true, answers::incrementAndGet));

            assertTrue(String.valueOf(e.getMessage()).contains("did not answer"), e.getMessage());
            assertEquals(0, requests.get());
            assertEquals(0, answers.get());
        } finally {
            client.stop();
            foreign.stop(0);
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void onlyTheOwnerCanReadTheKeyFile(@TempDir Path folder) throws Exception {
        Path file = Files.writeString(folder.resolve("server.key"), "old");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        ServerIdentity.create().writeKey(file);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        assertTrue(Files.readString(file).startsWith("-----BEGIN PRIVATE KEY-----\n"));
    }

    /**
     * Moves 15 seconds ahead at each call, so a wait of 60 seconds ends after a few attempts.
     */
    private static class SteppingClock extends Clock {
        private Instant now = Instant.EPOCH;

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(@Nullable ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            now = now.plusSeconds(15);
            return now;
        }
    }
}
