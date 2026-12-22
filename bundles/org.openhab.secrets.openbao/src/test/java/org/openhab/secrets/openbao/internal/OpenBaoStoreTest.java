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

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.SecretInfo;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

/**
 * Tests {@link OpenBaoStore}, {@link OpenBaoClient} and {@link AppRoleTokens} against {@link FakeOpenBao}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoStoreTest {

    private @NonNullByDefault({}) FakeOpenBao server;
    private @NonNullByDefault({}) HttpClient httpClient;
    private @NonNullByDefault({}) OpenBaoStore store;
    private final MutableClock clock = new MutableClock();

    @NonNullByDefault({})
    static class MutableClock extends Clock {
        private volatile Instant now = Instant.parse("2026-12-16T12:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        server = new FakeOpenBao();
        httpClient = new HttpClient();
        httpClient.start();
        store = store(null);
    }

    @AfterEach
    void tearDown() throws Exception {
        httpClient.stop();
        server.close();
    }

    private OpenBaoStore store(@Nullable String namespace) {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.url = server.uri().toString();
        config.roleId = FakeOpenBao.ROLE_ID;
        config.namespace = namespace == null ? "" : namespace;
        OpenBaoSettings settings = OpenBaoSettings.of(config);
        OpenBaoClient client = new OpenBaoClient(httpClient, settings.serverUri(), settings.namespace());
        return new OpenBaoStore(client, new AppRoleTokens(client, FakeOpenBao.ROLE_ID, FakeOpenBao.SECRET_ID, clock),
                settings);
    }

    private static String text(Optional<char[]> value) {
        return new String(value.orElseThrow());
    }

    @Test
    void getReadsTheValueField() throws Exception {
        server.putSecret("openhab/home/router", Map.of("value", "s3cret", "password", "pw"));
        assertEquals("s3cret", text(store.get(SecretName.parse("home/router"))));
        assertEquals("pw", text(store.get(SecretName.parse("home/router#password"))));
    }

    @Test
    void getReturnsEmptyForMissingSecretFieldOrNonTextValue() throws Exception {
        server.putRawSecret("openhab/complex", Map.of("value", new JsonObject(), "n", new JsonPrimitive(42)));
        assertTrue(store.get(SecretName.parse("missing")).isEmpty());
        assertTrue(store.get(SecretName.parse("complex#absent")).isEmpty());
        assertTrue(store.get(SecretName.parse("complex")).isEmpty());
        assertEquals("42", text(store.get(SecretName.parse("complex#n"))));
    }

    @Test
    void sealedServerIsAnOutage() {
        server.sealed = true;
        OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.get(SecretName.parse("router")));
        assertEquals(503, e.getStatus());
        assertTrue(String.valueOf(e.getMessage()).contains("sealed"));
    }

    @Test
    void unreachableServerIsAnOutage() {
        server.close();
        OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.get(SecretName.parse("router")));
        assertEquals(OpenBaoException.NO_RESPONSE, e.getStatus());
    }

    @Test
    void redirectIsNotFollowed() throws Exception {
        try (FakeOpenBao other = new FakeOpenBao()) {
            store.get(SecretName.parse("router"));
            server.redirectTo = other.uri();
            OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.get(SecretName.parse("router")));
            assertEquals(307, e.getStatus());
            assertEquals(0, other.requests(), "the token must not reach another server");
        }
    }

    @Test
    void refusedPathIsAnOutageAfterOneMoreLogin() {
        server.putSecret("openhab/router", Map.of("value", "x"));
        server.forbid("secret/data/openhab/router");
        OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.get(SecretName.parse("router")));
        assertEquals(403, e.getStatus());
        assertTrue(String.valueOf(e.getMessage()).contains("permission denied"));
        assertEquals(2, server.logins());
    }

    @Test
    void revokedTokenIsReplacedByANewLogin() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "x"));
        assertEquals("x", text(store.get(SecretName.parse("router"))));
        server.revokeTokens();
        assertEquals("x", text(store.get(SecretName.parse("router"))));
        assertEquals(2, server.logins());
    }

    @Test
    void tokenIsReusedUntilThreeQuartersOfTheLease() throws Exception {
        server.leaseSeconds = 100;
        server.putSecret("openhab/router", Map.of("value", "x"));
        store.get(SecretName.parse("router"));
        clock.advance(Duration.ofSeconds(74));
        store.get(SecretName.parse("router"));
        assertEquals(1, server.logins());
        clock.advance(Duration.ofSeconds(1));
        store.get(SecretName.parse("router"));
        assertEquals(2, server.logins());
    }

    @Test
    void concurrentCallersShareOneLogin() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "x"));
        CountDownLatch gate = new CountDownLatch(1);
        server.loginGate = gate;
        CompletableFuture<String> first = CompletableFuture
                .supplyAsync(() -> getQuietly(store, SecretName.parse("router")));
        CompletableFuture<String> second = CompletableFuture
                .supplyAsync(() -> getQuietly(store, SecretName.parse("router")));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (server.loginArrivals() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        // a second login, if the callers did not share one, would arrive in this time
        Thread.sleep(300);
        assertEquals(1, server.loginArrivals());
        gate.countDown();
        assertEquals("x", first.get(20, TimeUnit.SECONDS));
        assertEquals("x", second.get(20, TimeUnit.SECONDS));
        assertEquals(1, server.logins());
    }

    private static String getQuietly(OpenBaoStore store, SecretName name) {
        try {
            return text(store.get(name));
        } catch (OpenBaoException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void namespaceIsSent() throws Exception {
        OpenBaoStore inNamespace = store("team/home");
        inNamespace.get(SecretName.parse("router"));
        assertEquals(List.of("team/home", "team/home"), server.namespaces());
    }

    @Test
    void listReturnsNestedSecretsWithTheirModificationTime() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "x"));
        server.putSecret("openhab/home/garage/opener", Map.of("value", "x"));
        server.putSecret("openhab/bad name", Map.of("value", "x"));
        server.putSecret("other/ignored", Map.of("value", "x"));
        List<SecretInfo> secrets = store.list();
        assertEquals(List.of("home/garage/opener", "router"), secrets.stream().map(SecretInfo::name).toList());
        assertEquals(Instant.parse("2026-12-01T10:15:30.123456789Z"), secrets.get(0).lastModified());
    }

    @Test
    void listOfAnEmptyPrefixIsEmpty() throws Exception {
        assertEquals(List.of(), store.list());
    }

    @Test
    void putCreatesASecretAndKeepsOtherFields() throws Exception {
        store.put(SecretName.parse("router"), "first".toCharArray());
        assertEquals(new JsonPrimitive("first"), field("openhab/router", "value"));
        server.putSecret("openhab/router", Map.of("value", "first", "user", "admin"));
        store.put(SecretName.parse("router#password"), "pw".toCharArray());
        assertEquals(new JsonPrimitive("admin"), field("openhab/router", "user"));
        assertEquals(new JsonPrimitive("pw"), field("openhab/router", "password"));
    }

    @Test
    void removeDeletesTheSecretOrOneField() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "x", "password", "pw"));
        store.remove(SecretName.parse("router#password"));
        assertNull(field("openhab/router", "password"));
        assertEquals(new JsonPrimitive("x"), field("openhab/router", "value"));
        store.remove(SecretName.parse("router"));
        assertNull(server.secret("openhab/router"));
        store.remove(SecretName.parse("router"));
        store.remove(SecretName.parse("router#password"));
    }

    private @Nullable JsonElement field(String path, String name) {
        Map<String, JsonElement> fields = server.secret(path);
        return fields == null ? null : fields.get(name);
    }

    @Test
    void encryptAndDecryptRoundTrip() throws Exception {
        String ciphertext = store.encrypt("pässwörd 🔑".toCharArray(), "hue:bridge:1/password");
        assertTrue(ciphertext.startsWith("vault:v1:"));
        assertEquals("pässwörd 🔑", new String(store.decrypt(ciphertext, "hue:bridge:1/password")));
    }

    @Test
    void decryptWithAnotherContextFails() throws Exception {
        String ciphertext = store.encrypt("pw".toCharArray(), "hue:bridge:1/password");
        assertThrows(DecryptionException.class, () -> store.decrypt(ciphertext, "hue:bridge:2/password"));
        assertThrows(DecryptionException.class, () -> store.decrypt("garbage", "hue:bridge:1/password"));
    }

    @Test
    void decryptOutageIsNotADecryptionFailure() throws Exception {
        String ciphertext = store.encrypt("pw".toCharArray(), "ctx");
        server.sealed = true;
        OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.decrypt(ciphertext, "ctx"));
        assertEquals(503, e.getStatus());
    }

    @Test
    void ciphertextWithClosingBraceIsRefused() {
        server.ciphertextOverride = "vault:v1:abc}";
        assertThrows(OpenBaoException.class, () -> store.encrypt("pw".toCharArray(), "ctx"));
    }

    @Test
    void aRefusedLoginIsNotRepeatedUntilOpenBaoForgetsIt() throws Exception {
        AppRoleTokens tokens = new AppRoleTokens(new OpenBaoClient(httpClient, server.uri(), null), FakeOpenBao.ROLE_ID,
                "wrong", clock);
        for (int i = 0; i < 10; i++) {
            OpenBaoException e = assertThrows(OpenBaoException.class, tokens::token);
            assertEquals(400, e.getStatus());
            assertTrue(e.isLoginRefused());
        }
        assertEquals(1, server.logins(), "OpenBao locks the role after five refused logins");
        clock.advance(AppRoleTokens.REFUSED_WAIT);
        assertThrows(OpenBaoException.class, tokens::token);
        assertEquals(2, server.logins());
    }

    @Test
    void aLoginThatFailedForAnotherReasonIsRepeatedAtOnce() throws Exception {
        AppRoleTokens tokens = new AppRoleTokens(new OpenBaoClient(httpClient, server.uri(), null), FakeOpenBao.ROLE_ID,
                FakeOpenBao.SECRET_ID, clock);
        server.sealed = true;
        assertThrows(OpenBaoException.class, tokens::token);
        server.sealed = false;
        assertNotNull(tokens.token());
    }
}
