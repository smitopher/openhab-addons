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
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.StringRequestContent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.Secret;
import org.openhab.secrets.openbao.internal.EmbeddedKeyTest.MemoryStorage;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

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
    private static final Set<Integer> USED_PORTS = new HashSet<>();

    private @TempDir @NonNullByDefault({}) Path folder;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private @NonNullByDefault({}) ServerIdentity identity;
    private @NonNullByDefault({}) HttpClient http;
    private @Nullable EmbeddedServer server;
    private int port;

    /**
     * Records what the server reports.
     */
    private class Recorder implements EmbeddedServer.Listener {
        // replaced before a reset, which makes the server ready again
        volatile CompletableFuture<OpenBaoStore> ready = new CompletableFuture<>();
        final CompletableFuture<Boolean> announced = new CompletableFuture<>();
        final CompletableFuture<String> unavailable = new CompletableFuture<>();
        volatile String lastReason = "none";

        @Override
        public void ready(OpenBaoStore store) {
            ready.complete(store);
        }

        @Override
        public void announceReady() {
            EmbeddedServer current = server;
            announced.complete(ready.isDone() && current != null && !Thread.holdsLock(current));
        }

        @Override
        public void unavailable(String reason) {
            lastReason = reason;
            unavailable.complete(reason);
        }

        @Override
        public void resetting() {
            lastReason = "resetting";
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
        identity = ServerIdentity.create();
        http = ServerIdentityTest.client(identity);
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

    // The server also uses the next port. The system often returns ports in a row, so tests that run in parallel must
    // not
    // get overlapping pairs.
    private static synchronized int freePortPair() throws IOException {
        for (int attempt = 0; attempt < 20; attempt++) {
            int candidate;
            try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                candidate = socket.getLocalPort();
            }
            if (candidate < 65534 && !USED_PORTS.contains(candidate) && !USED_PORTS.contains(candidate + 1)) {
                try (ServerSocket next = new ServerSocket(candidate + 1, 1, InetAddress.getLoopbackAddress())) {
                    USED_PORTS.add(candidate);
                    USED_PORTS.add(candidate + 1);
                    return candidate;
                } catch (IOException e) {
                    // taken, try another
                }
            }
        }
        throw new IOException("No two free ports in a row");
    }

    private Recorder start(MemoryStorage storage) {
        return start(storage, false);
    }

    private Recorder start(MemoryStorage storage, boolean webUi) {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.mode = OpenBaoConfiguration.MODE_EMBEDDED;
        config.port = port;
        Recorder recorder = new Recorder();
        EmbeddedServer started = new EmbeddedServer(
                new EmbeddedServer.Environment(folder.resolve("openbao"), scheduler,
                        (uri, target) -> fail("no download"), "test", null),
                storage, OpenBaoSettings.embedded(config), Objects.requireNonNull(System.getenv("OPENBAO_TEST_BAO")),
                webUi, identity, http, Clock.systemUTC(), recorder);
        server = started;
        started.start();
        return recorder;
    }

    private static String password(OpenBaoStore store, SecretName name) throws OpenBaoException {
        try (Secret secret = store.get(name).orElseThrow()) {
            return new String(secret.get("password").orElseThrow());
        }
    }

    @Test
    void firstStartSetsUpOpenBaoAndLaterStartsUnsealIt() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        Recorder first = start(storage);
        OpenBaoStore store = first.awaitReady();
        assertTrue(first.announced.get(START_SECONDS, TimeUnit.SECONDS), "announced after ready, without the lock");
        SecretName name = SecretName.parse("test/router#password");
        store.putField(name, "hunter2".toCharArray());
        assertEquals("hunter2", password(store, name));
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
        assertTrue(running.hasRecoveryKey());
        Optional<String> recovery = running.takeRecoveryKey();
        assertTrue(recovery.isPresent());
        assertFalse(running.hasRecoveryKey());
        assertTrue(running.takeRecoveryKey().isEmpty(), "the recovery key is shown once");

        running.stop();
        Recorder second = start(storage);
        OpenBaoStore unsealed = second.awaitReady();
        assertEquals("hunter2", password(unsealed, name));
        assertEquals("pin", new String(unsealed.decrypt(ciphertext, "hue:bridge:1/password")));
        assertFalse(second.unavailable.isDone(), second.lastReason);
    }

    @Test
    void startsAgainIfTheKeysOfTheFirstStartWereNotSaved() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        start(storage).awaitReady();
        Path openbao = folder.resolve("openbao");
        assertFalse(Files.exists(openbao.resolve(EmbeddedOpenBao.MARKER_FILE)));
        Objects.requireNonNull(server).stop();

        // what a stop between the answer of OpenBao and the save of its keys leaves
        Files.delete(openbao.resolve(EmbeddedOpenBao.STATE_FILE));
        Files.delete(openbao.resolve(EmbeddedOpenBao.RECOVERY_FILE));
        Files.createFile(openbao.resolve(EmbeddedOpenBao.MARKER_FILE));

        Recorder second = start(storage);
        OpenBaoStore store = second.awaitReady();
        assertFalse(second.unavailable.isDone(), second.lastReason);
        store.putField(SecretName.parse("test/router#password"), "hunter2".toCharArray());
        assertTrue(Objects.requireNonNull(server).takeRecoveryKey().isPresent());
        assertFalse(Files.exists(openbao.resolve(EmbeddedOpenBao.MARKER_FILE)));
    }

    @Test
    void savesTheRecoveryKeyIfTheFirstStartStoppedBefore() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        OpenBaoStore store = start(storage).awaitReady();
        SecretName name = SecretName.parse("test/router#password");
        store.putField(name, "hunter2".toCharArray());
        EmbeddedServer first = Objects.requireNonNull(server);
        String recoveryKey = first.takeRecoveryKey().orElseThrow();
        first.stop();
        Files.createFile(folder.resolve("openbao").resolve(EmbeddedOpenBao.MARKER_FILE));

        OpenBaoStore again = start(storage).awaitReady();
        assertEquals("hunter2", password(again, name));
        assertEquals(recoveryKey, Objects.requireNonNull(server).takeRecoveryKey().orElseThrow());
    }

    @Test
    void aStopDuringTheFirstStartNeedsNoReset() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        Path marker = folder.resolve("openbao").resolve(EmbeddedOpenBao.MARKER_FILE);
        start(storage);
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(START_SECONDS);
        while (!Files.exists(marker) && System.nanoTime() < end) {
            Thread.sleep(5);
        }
        assertTrue(Files.exists(marker));
        Objects.requireNonNull(server).stop();

        Recorder second = start(storage);
        second.awaitReady();
        assertFalse(second.unavailable.isDone(), second.lastReason);
        assertTrue(Objects.requireNonNull(server).hasRecoveryKey());
    }

    @Test
    void webUiStartsAndStopsWithTheSetting() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        String webUi = "https://127.0.0.1:" + port + "/ui/";
        for (boolean on : new boolean[] { false, true, false }) {
            start(storage, on).awaitReady();
            ContentResponse response = http.GET(webUi);
            assertEquals(on ? 200 : 404, response.getStatus());
            assertEquals(on, response.getContentAsString().contains("<title>OpenBao</title>"));
            Objects.requireNonNull(server).stop();
            assertThrows(ExecutionException.class, () -> http.GET(webUi), "nothing answers after the stop");
        }
    }

    private ContentResponse post(String path, @Nullable String token, String json) throws Exception {
        return http.newRequest("https://127.0.0.1:" + port + "/v1/" + path).method("POST").headers(headers -> {
            if (token != null) {
                headers.put("X-Vault-Token", token);
            }
        }).body(new StringRequestContent("application/json", json)).timeout(10, TimeUnit.SECONDS).send();
    }

    private static JsonObject auth(ContentResponse response) {
        assertEquals(200, response.getStatus(), response.getContentAsString());
        return JsonParser.parseString(response.getContentAsString()).getAsJsonObject().getAsJsonObject("auth");
    }

    @Test
    void peopleLogInWithThePeoplePolicyAndOpenHabCannotGrantMore() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        OpenBaoStore store = start(storage).awaitReady();

        store.setUserPassword("alice", "correct-horse".toCharArray());

        JsonObject alice = auth(post("auth/userpass/login/alice", null, "{\"password\":\"correct-horse\"}"));
        assertTrue(alice.get("policies").toString().contains(EmbeddedOpenBao.PEOPLE_POLICY), alice.toString());
        assertFalse(alice.get("policies").toString().contains("\"" + EmbeddedOpenBao.POLICY + "\""), alice.toString());
        ContentResponse decrypt = post("transit/decrypt/openhab", alice.get("client_token").getAsString(),
                "{\"ciphertext\":\"vault:v1:AAAA\",\"context\":\"eA==\"}");
        assertEquals(403, decrypt.getStatus(), "people cannot decrypt");

        // openHAB's own login may create people, but only with the people policy
        JsonObject state = JsonParser
                .parseString(new String(EmbeddedKey.load(storage)
                        .readFile(folder.resolve("openbao").resolve(EmbeddedOpenBao.STATE_FILE),
                                EmbeddedOpenBao.STATE_PURPOSE)
                        .orElseThrow(), StandardCharsets.UTF_8))
                .getAsJsonObject();
        JsonObject openhab = auth(post("auth/approle/login", null, "{\"role_id\":\"" + state.get("roleId").getAsString()
                + "\",\"secret_id\":\"" + state.get("secretId").getAsString() + "\"}"));
        ContentResponse escalation = post("auth/userpass/users/mallory", openhab.get("client_token").getAsString(),
                "{\"password\":\"x\",\"token_policies\":[\"" + EmbeddedOpenBao.POLICY + "\"]}");
        assertEquals(403, escalation.getStatus(), escalation.getContentAsString());
        ContentResponse added = post("auth/userpass/users/mallory", openhab.get("client_token").getAsString(),
                "{\"password\":\"x\",\"token_policies\":[\"" + EmbeddedOpenBao.PEOPLE_POLICY + "\",\""
                        + EmbeddedOpenBao.POLICY + "\"]}");
        assertEquals(403, added.getStatus(), added.getContentAsString());

        Path audit = folder.resolve("openbao").resolve(EmbeddedOpenBao.AUDIT_FILE);
        assertTrue(Files.size(audit) > 0);
        assertFalse(Files.readString(audit).contains("correct-horse"));
    }

    @Test
    void resetDeletesEverySecretAndReplacesTheKey() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        Recorder recorder = start(storage);
        OpenBaoStore store = recorder.awaitReady();
        SecretName name = SecretName.parse("test/router#password");
        store.putField(name, "hunter2".toCharArray());
        byte[] oldKey = Objects.requireNonNull(storage.values.get(EmbeddedKey.STORAGE_NAME)).clone();
        EmbeddedServer running = Objects.requireNonNull(server);
        assertTrue(running.takeRecoveryKey().isPresent());

        recorder.ready = new CompletableFuture<>();
        running.reset();
        OpenBaoStore empty = recorder.awaitReady();

        assertTrue(empty.get(name).isEmpty());
        assertFalse(Arrays.equals(oldKey, storage.values.get(EmbeddedKey.STORAGE_NAME)));
        assertTrue(running.takeRecoveryKey().isPresent(), "the new server has a new recovery key");
        empty.putField(name, "correct-horse".toCharArray());
        assertEquals("correct-horse", password(empty, name));
    }

    @Test
    void resetKeepsTheKeyThatRootSealed() throws Exception {
        MemoryStorage writable = new MemoryStorage(true);
        EmbeddedKey.load(writable).clear();
        MemoryStorage readOnly = new MemoryStorage(false);
        readOnly.values.putAll(writable.values);
        Recorder recorder = start(readOnly);
        recorder.awaitReady();

        recorder.ready = new CompletableFuture<>();
        Objects.requireNonNull(server).reset();
        recorder.awaitReady();

        assertArrayEquals(writable.values.get(EmbeddedKey.STORAGE_NAME), readOnly.values.get(EmbeddedKey.STORAGE_NAME));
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

    @Test
    void sendsNothingToAnotherProgramOnItsPort() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        start(storage).awaitReady();
        Objects.requireNonNull(server).stop();

        try (ServerSocket other = new ServerSocket(port, 5, InetAddress.getByName("127.0.0.1"))) {
            other.setSoTimeout(3000);
            Recorder second = start(storage);
            String reason = second.unavailable.get(START_SECONDS, TimeUnit.SECONDS);
            assertTrue(reason.contains("Another program uses the port " + port), reason);
            assertTrue(reason.contains("tries again"), reason);
            assertThrows(SocketTimeoutException.class, other::accept, "openHAB contacted the other program");
        }
    }

    @Test
    void privateTlsKeyIsNotOnTheDiskWhileTheServerRuns() throws Exception {
        Path directory = Files.createDirectories(folder.resolve("openbao"));
        // left by a crash
        Files.writeString(directory.resolve(BaoProcess.KEY_FILE), "old key");
        MemoryStorage storage = new MemoryStorage(true);
        OpenBaoStore store = start(storage).awaitReady();
        assertTrue(Files.exists(directory.resolve(BaoProcess.CERTIFICATE_FILE)));
        assertFalse(Files.exists(directory.resolve(BaoProcess.KEY_FILE)));

        // OpenBao reads its files again on SIGHUP, which a terminal sends when it closes, and must keep the loaded key
        long pid = Long.parseLong(Files.readString(directory.resolve("bao.pid")).split(" ")[0]);
        if (!OS.WINDOWS.isCurrentOs()) {
            assertEquals(0, new ProcessBuilder("kill", "-HUP", Long.toString(pid)).start().waitFor());
            Thread.sleep(1000);
        }
        HttpClient second = ServerIdentityTest.client(identity);
        try {
            assertEquals(200, second.GET("https://127.0.0.1:" + port + "/v1/sys/health").getStatus());
        } finally {
            second.stop();
        }
        assertTrue(store.get(SecretName.parse("test/none")).isEmpty());
    }
}
