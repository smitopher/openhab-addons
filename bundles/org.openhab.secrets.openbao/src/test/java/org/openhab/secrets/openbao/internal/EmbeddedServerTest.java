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

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.secrets.openbao.internal.EmbeddedKeyTest.MemoryStorage;

/**
 * Runs embedded mode with a real <code>bao</code> program, named by the environment variable
 * <code>OPENBAO_TEST_BAO</code>.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@EnabledIfEnvironmentVariable(named = "OPENBAO_TEST_BAO", matches = ".+")
class EmbeddedServerTest {

    private static final long START_SECONDS = 90;

    private @TempDir @NonNullByDefault({}) Path folder;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private @NonNullByDefault({}) HttpClient http;
    private @Nullable EmbeddedServer server;
    private int port;

    /**
     * Records what the server reports.
     */
    private static class Recorder implements EmbeddedServer.Listener {
        final CompletableFuture<OpenBaoStore> ready = new CompletableFuture<>();
        final CompletableFuture<String> unavailable = new CompletableFuture<>();
        volatile String lastReason = "none";

        @Override
        public void ready(OpenBaoStore store) {
            ready.complete(store);
        }

        @Override
        public void unavailable(String reason) {
            lastReason = reason;
            unavailable.complete(reason);
        }

        // a server that stops is started again later, so a timeout names the last reason
        OpenBaoStore awaitReady() throws Exception {
            try {
                return ready.get(START_SECONDS, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                throw new AssertionError("Not ready after " + START_SECONDS + " s. Last reason: " + lastReason, e);
            }
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        http = new HttpClient();
        http.start();
        port = freePortPair();
    }

    @AfterEach
    void tearDown() throws Exception {
        EmbeddedServer current = server;
        if (current != null) {
            current.stop();
        }
        scheduler.shutdownNow();
        http.stop();
    }

    // the server also uses the next port
    private static int freePortPair() throws IOException {
        for (int attempt = 0; attempt < 20; attempt++) {
            int candidate;
            try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                candidate = socket.getLocalPort();
            }
            if (candidate < 65534) {
                try (ServerSocket next = new ServerSocket(candidate + 1, 1, InetAddress.getLoopbackAddress())) {
                    return candidate;
                } catch (IOException e) {
                    // taken, try another
                }
            }
        }
        throw new IOException("No two free ports in a row");
    }

    private Recorder start(MemoryStorage storage) {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.mode = OpenBaoConfiguration.MODE_EMBEDDED;
        config.port = port;
        Recorder recorder = new Recorder();
        EmbeddedServer started = new EmbeddedServer(
                new EmbeddedServer.Environment(folder.resolve("openbao"), scheduler,
                        (uri, target) -> fail("no download"), "test", null),
                storage, OpenBaoSettings.embedded(config), Objects.requireNonNull(System.getenv("OPENBAO_TEST_BAO")),
                http, Clock.systemUTC(), recorder);
        server = started;
        started.start();
        return recorder;
    }

    @Test
    void firstStartSetsUpOpenBaoAndLaterStartsUnsealIt() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        Recorder first = start(storage);
        OpenBaoStore store = first.awaitReady();
        SecretName name = SecretName.parse("test/router#password");
        store.put(name, "hunter2".toCharArray());
        assertEquals("hunter2", new String(store.get(name).orElseThrow()));
        String ciphertext = store.encrypt("pin".toCharArray(), "hue:bridge:1/password");
        assertEquals("pin", new String(store.decrypt(ciphertext, "hue:bridge:1/password")));

        // the root token is gone, and nothing on disk holds a secret in plaintext
        byte[] state = EmbeddedKey.load(storage)
                .readFile(folder.resolve("openbao").resolve(EmbeddedOpenBao.STATE_FILE), EmbeddedOpenBao.STATE_PURPOSE)
                .orElseThrow();
        assertFalse(new String(state, StandardCharsets.UTF_8).contains("rootToken"));
        try (var files = Files.walk(folder)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                String content = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
                assertFalse(content.contains("hunter2"), file.toString());
            }
        }

        EmbeddedServer running = Objects.requireNonNull(server);
        Optional<String> recovery = running.takeRecoveryKey();
        assertTrue(recovery.isPresent());
        assertTrue(running.takeRecoveryKey().isEmpty(), "the recovery key is shown once");

        running.stop();
        Recorder second = start(storage);
        OpenBaoStore unsealed = second.awaitReady();
        assertEquals("hunter2", new String(unsealed.get(name).orElseThrow()));
        assertEquals("pin", new String(unsealed.decrypt(ciphertext, "hue:bridge:1/password")));
        assertFalse(second.unavailable.isDone());
    }

    @Test
    void dataFromOtherHardwareIsRefused() throws Exception {
        start(new MemoryStorage(true)).awaitReady();
        Objects.requireNonNull(server).stop();

        Recorder other = start(new MemoryStorage(true));
        String reason = other.unavailable.get(START_SECONDS, TimeUnit.SECONDS);
        assertTrue(reason.contains("other hardware"), reason);
        assertFalse(other.ready.isDone());
    }
}
