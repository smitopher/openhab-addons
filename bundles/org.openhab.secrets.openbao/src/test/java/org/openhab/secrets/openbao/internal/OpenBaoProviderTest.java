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
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Dictionary;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.HttpProxy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretShape;
import org.osgi.service.cm.Configuration;
import org.osgi.service.cm.ConfigurationAdmin;

import com.google.gson.JsonPrimitive;

/**
 * Tests {@link OpenBaoProvider}: the start with a stored secret_id, the enrollment with a wrapping token, and the
 * failures that leave the provider unavailable.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class OpenBaoProviderTest {

    // a self-signed test CA, public certificate only
    private static final String CA_PEM = "-----BEGIN CERTIFICATE-----" + "\n"
            + "MIIBazCCARCgAwIBAgIUAKBflvBju0S9N1gaIJOw0x5s48kwCgYIKoZIzj0EAwIw" + "\n"
            + "GjEYMBYGA1UEAwwPb3BlbkhBQiB0ZXN0IENBMCAXDTI2MTIxODA0MDYyNFoYDzIx" + "\n"
            + "MjYxMTI0MDQwNjI0WjAaMRgwFgYDVQQDDA9vcGVuSEFCIHRlc3QgQ0EwWTATBgcq" + "\n"
            + "hkjOPQIBBggqhkjOPQMBBwNCAATBHt81L6+puyVQdgKz5h5v6nf0vtkJ+JVpB9Ie" + "\n"
            + "G5a7XrAK8EXXl5UTQp81vfjMSBIGB5IjM6bVTS30ty8O/9JjozIwMDAdBgNVHQ4E" + "\n"
            + "FgQUZUwrnf+w53h91vtDca4y3RYpZZAwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO" + "\n"
            + "PQQDAgNJADBGAiEAlq1v72K409eblPKIRmk6hyup9k06Mqt1ZSJTy18Qv8MCIQCI" + "\n"
            + "sGTJf87LhozoIp06tLGqyGFipZ2reuNl2ZHy8nyVGQ==" + "\n" + "-----END CERTIFICATE-----";

    private @Mock @NonNullByDefault({}) PlatformSecureStorage storage;
    private @Mock @NonNullByDefault({}) ConfigurationAdmin configurationAdmin;
    private @Mock @NonNullByDefault({}) Configuration configuration;

    private @NonNullByDefault({}) FakeOpenBao server;
    private final List<HttpClient> httpClients = new ArrayList<>();
    private final List<OpenBaoProvider> providers = new ArrayList<>();

    /** Runs each task at once, so that the enrollment finishes inside the constructor. */
    @NonNullByDefault({})
    private static class DirectExecutor extends AbstractExecutorService {
        private boolean shutdown;

        @Override
        public void execute(Runnable command) {
            command.run();
        }

        @Override
        public void shutdown() {
            shutdown = true;
        }

        @Override
        public List<Runnable> shutdownNow() {
            shutdown = true;
            return List.of();
        }

        @Override
        public boolean isShutdown() {
            return shutdown;
        }

        @Override
        public boolean isTerminated() {
            return shutdown;
        }

        @Override
        public boolean awaitTermination(long timeout, TimeUnit unit) {
            return true;
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        server = new FakeOpenBao();
        server.putSecret("openhab/router", Map.of("value", "s3cret"));
        when(storage.getBackendId()).thenReturn("pkcs11");
        when(storage.isWritable()).thenReturn(true);
        when(storage.load(anyString())).thenReturn(Optional.empty());
        when(configurationAdmin.getConfiguration(OpenBaoProvider.CONFIGURATION_PID, null)).thenReturn(configuration);
    }

    @AfterEach
    void tearDown() throws Exception {
        providers.forEach(OpenBaoProvider::deactivate);
        for (HttpClient client : httpClients) {
            assertTrue(client.isStopped(), "deactivate() stops the HTTP client");
        }
        server.close();
    }

    private Map<String, Object> properties() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("mode", "external");
        properties.put("url", server.uri().toString());
        properties.put("roleId", FakeOpenBao.ROLE_ID);
        return properties;
    }

    private OpenBaoProvider provider(Map<String, Object> properties) {
        OpenBaoProvider provider = new OpenBaoProvider(storage, configurationAdmin, new DirectExecutor(),
                Clock.systemUTC(), properties, sslContextFactory -> {
                    HttpClient client = new HttpClient();
                    client.start();
                    httpClients.add(client);
                    return client;
                });
        providers.add(provider);
        return provider;
    }

    private void storeSecretId(String secretId) throws PlatformKeyException {
        when(storage.load(OpenBaoProvider.STORAGE_NAME))
                .thenAnswer(invocation -> Optional.of(secretId.getBytes(StandardCharsets.UTF_8)));
    }

    private static String reason(OpenBaoProvider provider) {
        SecretProviderException e = assertThrows(SecretProviderException.class, () -> provider.get("router"));
        return String.valueOf(e.getMessage());
    }

    private static String value(OpenBaoProvider provider, String name) throws SecretProviderException {
        try (Secret secret = provider.get(name).orElseThrow()) {
            return new String(secret.get().orElseThrow());
        }
    }

    @Test
    void storedSecretIdIsUsedForTheLogin() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID + "\n");
        OpenBaoProvider provider = provider(properties());
        assertEquals("openbao", provider.getId());
        assertTrue(provider.isWritable());
        assertEquals("s3cret", value(provider, "router"));
        assertEquals(Optional.of(URI.create(server.uri() + "/ui/")), provider.getManagementUrl());
        verify(storage, never()).store(anyString(), any());
    }

    @Test
    void invalidNameIsNotFoundForGetAndRefusedForWrites() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = provider(properties());
        assertTrue(provider.get("../router").isEmpty());
        assertThrows(IllegalArgumentException.class, () -> provider.putField("../router", "x".toCharArray()));
        assertThrows(IllegalArgumentException.class, () -> provider.remove("a//b"));
    }

    @Test
    void withoutSecretIdTheProviderAsksForAWrappingToken() throws Exception {
        OpenBaoProvider provider = provider(properties());
        assertTrue(reason(provider).contains("wrapping token"));
        assertThrows(SecretProviderException.class, () -> provider.encrypt("x".toCharArray(), "ctx"));
        assertThrows(SecretProviderException.class, provider::list);
    }

    @Test
    void withReadOnlyStorageTheProviderNamesTheCredential() throws Exception {
        when(storage.isWritable()).thenReturn(false);
        OpenBaoProvider provider = provider(properties());
        assertTrue(reason(provider).contains("'" + OpenBaoProvider.STORAGE_NAME + "'"));
    }

    @Test
    void failingStorageMakesTheProviderUnavailable() throws Exception {
        when(storage.load(OpenBaoProvider.STORAGE_NAME)).thenThrow(new PlatformKeyException("TPM not found"));
        OpenBaoProvider provider = provider(properties());
        assertTrue(reason(provider).contains("TPM not found"));
    }

    @Test
    void invalidConfigurationMakesTheProviderUnavailable() {
        Map<String, Object> properties = properties();
        properties.put("url", "http://bao.example.org:8200");
        OpenBaoProvider provider = provider(properties);
        assertTrue(reason(provider).contains("'url'"));
        assertEquals(Optional.empty(), provider.getManagementUrl());
        assertTrue(httpClients.isEmpty());
    }

    @Test
    void unknownModeMakesTheProviderUnavailable() {
        Map<String, Object> properties = properties();
        properties.put("mode", "cloud");
        assertTrue(reason(provider(properties)).contains("'mode'"));
        assertTrue(httpClients.isEmpty());
    }

    @Test
    void externalModeHasNoRecoveryKeyResetOrUsers() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = provider(properties());
        assertEquals("s3cret", value(provider, "router"));
        assertThrows(EmbeddedException.class, provider::takeRecoveryKey);
        assertThrows(EmbeddedException.class, provider::reset);
        assertThrows(SecretProviderException.class, () -> provider.setUserPassword("alice", "x".toCharArray()));
        for (String name : new String[] { "", "Alice", "../approle/role/openhab", "alice/policies", ".alice" }) {
            assertThrows(IllegalArgumentException.class, () -> provider.setUserPassword(name, "x".toCharArray()), name);
        }
    }

    @Test
    void embeddedModeIsTheDefault() {
        assertTrue(reason(provider(new HashMap<>())).contains("Embedded mode is not available"));
    }

    @Test
    void embeddedModeThatCannotStartReportsTheProblem() throws Exception {
        OpenBaoProvider provider = provider(new HashMap<>());
        EncryptionKeyState state = provider.getKeyState();
        assertTrue(String.valueOf(state.problem()).contains("Embedded mode is not available"), state.toString());
        assertFalse(state.starting());
        assertFalse(state.writable());
        assertNull(state.setupCommand());
    }

    @Test
    void reportsWhetherTheExternalServerCanBeUsed() throws Exception {
        when(storage.getBackendId()).thenReturn("systemd-creds");
        when(storage.isWritable()).thenReturn(false);
        EncryptionKeyState notEnrolled = provider(properties()).getKeyState();
        assertNull(notEnrolled.problem());
        assertNull(notEnrolled.keyId());
        String commands = String.valueOf(notEnrolled.setupCommand());
        assertTrue(commands.contains("--name=" + OpenBaoProvider.STORAGE_NAME + " - "), commands);
        assertTrue(commands.contains("Enter the secret_id"), commands);

        storeSecretId(FakeOpenBao.SECRET_ID);
        EncryptionKeyState enrolled = provider(properties()).getKeyState();
        assertNotNull(enrolled.keyId());
        assertNull(enrolled.problem());
        assertTrue(enrolled.recoveryKeyShown());
    }

    @Test
    void reportsALoginThatTheExternalServerRefuses() throws Exception {
        storeSecretId("wrong");
        EncryptionKeyState state = provider(properties()).getKeyState();
        assertNull(state.keyId());
        assertNotNull(state.problem());
        assertNull(state.setupCommand());

        when(storage.getBackendId()).thenReturn("systemd-creds");
        when(storage.isWritable()).thenReturn(false);
        state = provider(properties()).getKeyState();
        assertNotNull(state.problem());
        assertNotNull(state.setupCommand(), "root replaces the secret_id");
    }

    @Test
    void reportsAnExternalServerThatDoesNotAnswer() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        Map<String, Object> properties = properties();
        try (ServerSocket unused = new ServerSocket(0)) {
            properties.put("url", "http://127.0.0.1:" + unused.getLocalPort());
        }
        when(storage.getBackendId()).thenReturn("systemd-creds");
        when(storage.isWritable()).thenReturn(false);
        EncryptionKeyState state = provider(properties).getKeyState();
        assertNull(state.keyId());
        assertTrue(String.valueOf(state.problem()).contains("Cannot reach OpenBao"), state.toString());
        assertNull(state.setupCommand(), "another secret_id does not help");
    }

    @Test
    void reportsAnExternalServerThatCannotEncrypt() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        Map<String, Object> properties = properties();
        properties.put("transitMount", "missing");
        EncryptionKeyState state = provider(properties).getKeyState();
        assertNull(state.keyId());
        assertTrue(String.valueOf(state.problem()).contains("the encryption does not"), state.toString());
    }

    @Test
    void anOldLoginAfterAFailedEnrollmentIsTestedToo() throws Exception {
        storeSecretId("wrong");
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", "wrap-already-used");
        assertNotNull(provider(properties).getKeyState().problem());
    }

    @Test
    void aKeyThatRootMustSealIsAStepAndNotAProblem() throws Exception {
        when(storage.getBackendId()).thenReturn("systemd-creds");
        when(storage.isWritable()).thenReturn(false);
        OpenBaoProvider provider = provider(new HashMap<>());

        EncryptionKeyState state = provider.getKeyState();
        String commands = String.valueOf(state.setupCommand());
        assertTrue(commands.contains("--name=" + EmbeddedKey.STORAGE_NAME + " - "), commands);
        assertTrue(commands.contains(".service.d/secrets-openbao.conf"), commands);
        assertNull(state.problem());

        // with the key, the reason is something else
        when(storage.load(EmbeddedKey.STORAGE_NAME)).thenReturn(Optional.of(new byte[EmbeddedKey.KEY_SIZE]));
        assertNull(provider.getKeyState().setupCommand());
        assertNotNull(provider.getKeyState().problem());
    }

    @Test
    void embeddedModeWithoutItsEnvironmentIsUnavailable() throws Exception {
        Map<String, Object> properties = new HashMap<>();
        properties.put("mode", "embedded");
        OpenBaoProvider provider = provider(properties);
        assertTrue(reason(provider).contains("Embedded mode is not available"));
        // embedded mode has no engine that creates logins
        assertEquals(Set.of(), provider.getLeasedShapes());
        assertEquals(Optional.empty(), provider.get("lease:database/creds/iot"));
    }

    @Test
    void invalidCaCertificateMakesTheProviderUnavailable() {
        Map<String, Object> properties = properties();
        properties.put("caCertificate", "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----");
        OpenBaoProvider provider = provider(properties);
        assertTrue(reason(provider).contains("not valid"));
    }

    @Test
    void caCertificateIsAcceptedWithOrWithoutLineBreaks() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        for (String pem : List.of(CA_PEM, CA_PEM.replace("\n", ""), CA_PEM.replace("\n", " "))) {
            Map<String, Object> properties = properties();
            properties.put("caCertificate", pem);
            assertEquals("s3cret", value(provider(properties), "router"));
        }
    }

    @Test
    void systemProxyIsNotUsedForALoopbackServer() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = new OpenBaoProvider(storage, configurationAdmin, new DirectExecutor(),
                Clock.systemUTC(), properties(), sslContextFactory -> {
                    HttpClient client = new HttpClient();
                    // nothing listens on port 9, so a request through this proxy fails
                    client.getProxyConfiguration().addProxy(new HttpProxy("127.0.0.1", 9));
                    client.start();
                    httpClients.add(client);
                    return client;
                });
        providers.add(provider);
        assertEquals("s3cret", value(provider, "router"));
    }

    @Test
    void wrappingTokenEnrollsAndIsRemovedFromTheConfiguration() throws Exception {
        String secretId = "secret-new";
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", server.wrap(secretId));
        Dictionary<String, Object> stored = new Hashtable<>(properties);
        when(configuration.getProperties()).thenReturn(stored);

        provider(properties);

        ArgumentCaptor<byte[]> sealed = ArgumentCaptor.forClass(byte[].class);
        verify(storage).store(eq(OpenBaoProvider.STORAGE_NAME), sealed.capture());
        // the provider clears its copy after the call, so the captured array holds zeros now
        assertEquals(secretId.length(), sealed.getValue().length);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Dictionary<String, Object>> updated = ArgumentCaptor.forClass(Dictionary.class);
        verify(configuration).update(updated.capture());
        assertFalse(Collections.list(updated.getValue().keys()).contains("wrappingToken"));
        assertEquals(server.uri().toString(), updated.getValue().get("url"));
        assertEquals(1, server.revoked(), "the token of the check login is revoked");
    }

    @Test
    void storedValueIsTheUnwrappedSecretId() throws Exception {
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", server.wrap("secret-new"));
        when(configuration.getProperties()).thenReturn(new Hashtable<>(properties));
        List<String> storedValues = new ArrayList<>();
        doAnswer(invocation -> {
            storedValues.add(new String((byte[]) invocation.getArgument(1), StandardCharsets.UTF_8));
            return null;
        }).when(storage).store(anyString(), any());

        provider(properties);

        assertEquals(List.of("secret-new"), storedValues);
    }

    @Test
    void usedWrappingTokenLeavesTheStorageAndConfigurationAlone() throws Exception {
        String wrappingToken = server.wrap("secret-new");
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", wrappingToken);
        when(configuration.getProperties()).thenReturn(new Hashtable<>(properties));
        provider(properties);
        reset(storage, configuration);
        when(storage.isWritable()).thenReturn(true);

        OpenBaoProvider second = provider(properties);

        assertTrue(reason(second).contains("enrollment"));
        verify(storage, never()).store(anyString(), any());
        verify(configuration, never()).update(any());
    }

    @Test
    void usedWrappingTokenFallsBackToTheStoredSecretId() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", "wrap-already-used");

        OpenBaoProvider provider = provider(properties);

        assertEquals("s3cret", value(provider, "router"));
        verify(storage, never()).store(anyString(), any());
        verify(configuration, never()).update(any());
    }

    @Test
    void usedWrappingTokenWithoutStoredSecretIdNamesTheRevocation() throws Exception {
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", "wrap-already-used");

        String reason = reason(provider(properties));

        assertTrue(reason.contains("may be expired or already used"), reason);
        assertTrue(reason.contains("revoke all secret_id values of the role"), reason);
        verify(storage, never()).store(anyString(), any());
    }

    @Test
    void fallBackWarningEndsTheReasonWithAPeriod() {
        String warning = OpenBaoProvider
                .fallBackWarning("Cannot unwrap the wrapping token (HTTP status 400: wrapping token is not valid)");

        assertTrue(warning.contains("is not valid). openHAB uses the stored secret_id."), warning);
        assertFalse(OpenBaoProvider.fallBackWarning("Failed.").contains(".."));
    }

    @Test
    void secretIdOfAnotherRoleIsNotStored() throws Exception {
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", server.wrapForeign("foreign"));
        OpenBaoProvider provider = provider(properties);
        assertTrue(reason(provider).contains("enrollment"));
        verify(storage, never()).store(anyString(), any());
        verify(configuration, never()).update(any());
    }

    @Test
    void readOnlyStorageRefusesAWrappingToken() throws Exception {
        when(storage.isWritable()).thenReturn(false);
        String wrappingToken = server.wrap("secret-new");
        Map<String, Object> properties = properties();
        properties.put("wrappingToken", wrappingToken);

        OpenBaoProvider provider = provider(properties);

        assertTrue(reason(provider).contains("read-only"));
        verify(storage, never()).store(anyString(), any());
        // the token is still unused
        assertEquals("secret-new",
                new OpenBaoClient(httpClients.get(0), server.uri(), null).unwrapSecretId(wrappingToken));
    }

    @Test
    void deactivatedProviderIsUnavailable() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = provider(properties());
        provider.deactivate();
        assertTrue(reason(provider).contains("stopped"));
    }

    @Test
    void writesAndEncryptionGoThroughTheStore() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = provider(properties());
        provider.putField("garage#code", "1234".toCharArray());
        assertEquals(new JsonPrimitive("1234"), Objects.requireNonNull(server.secret("openhab/garage")).get("code"));
        assertEquals(List.of("garage", "router"), provider.list().stream().map(info -> info.name()).sorted().toList());
        provider.remove("garage");
        assertNull(server.secret("openhab/garage"));
        Ciphertext ciphertext = provider.encrypt("pw".toCharArray(), "thing:1/password");
        assertEquals("pw", new String(provider.decrypt(ciphertext, "thing:1/password")));
    }

    @Test
    void leasesEndWhenTheProviderStops() throws Exception {
        storeSecretId(FakeOpenBao.SECRET_ID);
        OpenBaoProvider provider = provider(properties());

        assertEquals(Set.of(SecretShape.LOGIN, SecretShape.FIELDS), provider.getLeasedShapes());
        try (Secret secret = provider.get("lease:database/creds/iot").orElseThrow()) {
            assertTrue(provider.renew(secret.getLease().orElseThrow()).isPresent());
        }
        assertEquals(Optional.empty(), provider.get("lease:secret/data/openhab/router"));
        assertEquals(1, server.leases.size());

        provider.deactivate();

        assertEquals(0, server.leases.size());
    }
}
