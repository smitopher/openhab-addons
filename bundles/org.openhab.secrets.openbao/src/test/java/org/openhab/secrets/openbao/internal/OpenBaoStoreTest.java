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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretLease;
import org.openhab.core.secrets.SecretShape;

import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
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

    private OpenBaoConfiguration configuration() {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.url = server.uri().toString();
        config.roleId = FakeOpenBao.ROLE_ID;
        return config;
    }

    private OpenBaoStore store(@Nullable String namespace) {
        OpenBaoConfiguration config = configuration();
        config.namespace = namespace == null ? "" : namespace;
        OpenBaoSettings settings = OpenBaoSettings.of(config);
        OpenBaoClient client = new OpenBaoClient(httpClient, settings.serverUri(), settings.namespace());
        return new OpenBaoStore(client, new AppRoleTokens(client, FakeOpenBao.ROLE_ID, FakeOpenBao.SECRET_ID, clock),
                settings, clock);
    }

    private static Optional<String> read(OpenBaoStore store, String name) throws OpenBaoException {
        SecretName parsed = SecretName.parse(name);
        String field = parsed.field();
        Optional<Secret> found = store.get(parsed);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        try (Secret secret = found.get()) {
            return (field == null ? secret.get() : secret.get(field)).map(String::new);
        }
    }

    private static String text(OpenBaoStore store, String name) throws OpenBaoException {
        return read(store, name).orElseThrow();
    }

    @Test
    void getReadsTheValueField() throws Exception {
        server.putSecret("openhab/home/router", Map.of("value", "s3cret", "password", "pw"));
        assertEquals("s3cret", text(store, "home/router"));
        assertEquals("pw", text(store, "home/router#password"));
    }

    @Test
    void getReadsAllFieldsAndKeepsJsonAsText() throws Exception {
        JsonObject object = new JsonObject();
        object.addProperty("a", 1);
        server.putRawSecret("openhab/complex",
                Map.of("value", object, "n", new JsonPrimitive(42), "gone", JsonNull.INSTANCE));
        assertTrue(read(store, "missing").isEmpty());
        assertTrue(read(store, "complex#absent").isEmpty());
        assertTrue(read(store, "complex#gone").isEmpty());
        assertEquals("{\"a\":1}", text(store, "complex"));
        assertEquals("42", text(store, "complex#n"));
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
            read(store, "router");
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
        assertEquals("x", text(store, "router"));
        server.revokeTokens();
        assertEquals("x", text(store, "router"));
        assertEquals(2, server.logins());
    }

    @Test
    void tokenIsReusedUntilThreeQuartersOfTheLease() throws Exception {
        server.leaseSeconds = 100;
        server.putSecret("openhab/router", Map.of("value", "x"));
        read(store, "router");
        clock.advance(Duration.ofSeconds(74));
        read(store, "router");
        assertEquals(1, server.logins());
        clock.advance(Duration.ofSeconds(1));
        read(store, "router");
        assertEquals(2, server.logins());
    }

    @Test
    void concurrentCallersShareOneLogin() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "x"));
        CountDownLatch gate = new CountDownLatch(1);
        server.loginGate = gate;
        CompletableFuture<String> first = CompletableFuture.supplyAsync(() -> getQuietly(store, "router"));
        CompletableFuture<String> second = CompletableFuture.supplyAsync(() -> getQuietly(store, "router"));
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

    private static String getQuietly(OpenBaoStore store, String name) {
        try {
            return text(store, name);
        } catch (OpenBaoException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void namespaceIsSent() throws Exception {
        OpenBaoStore inNamespace = store("team/home");
        read(inNamespace, "router");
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
        store.putField(SecretName.parse("router"), "first".toCharArray());
        assertEquals(new JsonPrimitive("first"), field("openhab/router", "value"));
        server.putSecret("openhab/router", Map.of("value", "first", "user", "admin"));
        store.putField(SecretName.parse("router#password"), "pw".toCharArray());
        assertEquals(new JsonPrimitive("admin"), field("openhab/router", "user"));
        assertEquals(new JsonPrimitive("pw"), field("openhab/router", "password"));
    }

    @Test
    void putReplacesTheWholeSecret() throws Exception {
        server.putSecret("openhab/router", Map.of("value", "old"));
        try (Secret login = Secret.ofLogin("iot".toCharArray(), "pw".toCharArray())) {
            store.put(SecretName.parse("router"), login);
        }
        assertEquals(Map.of("username", new JsonPrimitive("iot"), "password", new JsonPrimitive("pw")),
                server.secret("openhab/router"));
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

    private static final LeasePath IOT = LeasePath.parse("lease:database/creds/iot");

    private static String field(Secret secret, String name) {
        return new String(secret.get(name).orElseThrow());
    }

    @Test
    void aLoginWithALeaseHasItsOwnToken() throws Exception {
        store.login();
        Secret first = store.get(IOT).orElseThrow();
        Secret second = store.get(IOT).orElseThrow();

        assertEquals(SecretShape.LOGIN, first.getShape());
        assertEquals("v-iot-1", field(first, "username"));
        assertEquals("pw-1", field(first, "password"));
        assertEquals(new SecretLease("database/creds/iot/1", Duration.ofMinutes(10), true),
                first.getLease().orElseThrow());
        assertEquals(3, server.logins());

        // the lease of the other login stays
        store.release(first.getLease().orElseThrow());
        assertEquals(Set.of("database/creds/iot/2"), server.leases.keySet());
        assertEquals(Optional.empty(), store.renew(first.getLease().orElseThrow()));
        assertTrue(store.renew(second.getLease().orElseThrow()).isPresent());
    }

    @Test
    void aLeaseIsNotLongerThanItsToken() throws Exception {
        server.leaseSeconds = 300;
        SecretLease lease = store.get(IOT).orElseThrow().getLease().orElseThrow();
        assertEquals(Duration.ofMinutes(5), lease.duration());

        clock.advance(Duration.ofMinutes(4));
        server.renewedTokenSeconds = 300;
        assertEquals(Duration.ofMinutes(5), store.renew(lease).orElseThrow().duration());

        clock.advance(Duration.ofMinutes(4));
        server.renewedTokenSeconds = 120;
        assertEquals(Duration.ofMinutes(2), store.renew(lease).orElseThrow().duration());
    }

    @Test
    void aTokenWithoutAnEndDoesNotLimitALease() throws Exception {
        server.leaseSeconds = 0;
        SecretLease lease = store.get(IOT).orElseThrow().getLease().orElseThrow();

        assertEquals(Duration.ofMinutes(10), lease.duration());
        assertEquals(Duration.ofMinutes(10), store.renew(lease).orElseThrow().duration());
    }

    @Test
    void aLeaseThatOpenBaoEndedIsNotRenewed() throws Exception {
        SecretLease lease = store.get(IOT).orElseThrow().getLease().orElseThrow();
        server.revokeTokens();
        assertEquals(Optional.empty(), store.renew(lease));

        SecretLease other = store.get(IOT).orElseThrow().getLease().orElseThrow();
        server.leases.clear();
        assertEquals(Optional.empty(), store.renew(other));
    }

    @Test
    void anOutageIsNotTheEndOfALease() throws Exception {
        SecretLease lease = store.get(IOT).orElseThrow().getLease().orElseThrow();
        server.sealed = true;
        assertThrows(OpenBaoException.class, () -> store.renew(lease));

        server.sealed = false;
        assertTrue(store.renew(lease).isPresent());
    }

    @Test
    void aFailedLoginLeavesNoToken() throws Exception {
        assertEquals(Optional.empty(), store.get(LeasePath.parse("lease:database/creds/other")));
        assertEquals(1, server.revoked());
        assertEquals(Optional.empty(), store.get(LeasePath.parse("lease:rabbitmq/creds/other")));
        assertEquals(2, server.revoked());

        server.forbid("database/creds/iot");
        OpenBaoException e = assertThrows(OpenBaoException.class, () -> store.get(IOT));
        assertEquals(403, e.getStatus());
        assertEquals(3, server.revoked());

        assertThrows(OpenBaoException.class, () -> store.get(LeasePath.parse("lease:database/creds/nolease")));
        assertEquals(4, server.revoked());
    }

    @Test
    void tokensOfEndedLeasesAreRevoked() throws Exception {
        store.get(IOT);
        clock.advance(Duration.ofMinutes(10));

        store.get(IOT);

        assertEquals(1, server.revoked());
    }

    @Test
    void closeEndsAllLeases() throws Exception {
        store.get(IOT);
        store.get(IOT);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            store.close(executor);
        } finally {
            executor.shutdownNow();
        }

        assertEquals(Set.of(), server.leases.keySet());
        assertThrows(OpenBaoException.class, () -> store.get(IOT));
        assertEquals(Set.of(), server.leases.keySet());
    }

    @Test
    void aRefusedLoginForALeaseIsNotRepeated() throws Exception {
        OpenBaoSettings settings = OpenBaoSettings.of(configuration());
        OpenBaoClient client = new OpenBaoClient(httpClient, settings.serverUri(), null);
        OpenBaoStore refused = new OpenBaoStore(client, new AppRoleTokens(client, FakeOpenBao.ROLE_ID, "wrong", clock),
                settings, clock);

        ExecutorService executor = Executors.newFixedThreadPool(8);
        try {
            List<Callable<Optional<Secret>>> calls = Collections.nCopies(8, () -> refused.get(IOT));
            for (Future<Optional<Secret>> result : executor.invokeAll(calls, 20, TimeUnit.SECONDS)) {
                assertThrows(ExecutionException.class, result::get);
            }
        } finally {
            executor.shutdownNow();
        }
        for (int i = 0; i < 3; i++) {
            assertThrows(OpenBaoException.class, () -> refused.get(IOT));
            assertThrows(OpenBaoException.class, refused::login);
        }

        assertEquals(1, server.logins());
    }

    @Test
    void aFixedLoginEndsWithItsPassword() throws Exception {
        JsonObject login = new JsonObject();
        login.addProperty("username", "fixed");
        login.addProperty("password", "pw");
        login.addProperty("last_password", "old");
        login.addProperty("ttl", 90);
        login.addProperty("rotation_period", 3600);
        login.addProperty("last_vault_rotation", "2027-01-01T00:00:00Z");
        server.fixedLogin = login;

        try (Secret secret = store.get(LeasePath.parse("lease:database/static-creds/fixed")).orElseThrow()) {
            assertEquals(Set.of("username", "password"), secret.getFieldNames());
            assertEquals("pw", field(secret, "password"));
            assertEquals(new SecretLease("", Duration.ofSeconds(90), false), secret.getLease().orElseThrow());
        }
        assertEquals(0, server.leases.size());

        login.remove("ttl");
        assertThrows(OpenBaoException.class, () -> store.get(LeasePath.parse("lease:database/static-creds/fixed")));
    }
}
