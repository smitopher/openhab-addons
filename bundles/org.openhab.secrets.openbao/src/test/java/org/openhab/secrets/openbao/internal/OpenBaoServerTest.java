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

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Response;
import org.osgi.service.cm.Configuration;
import org.osgi.service.cm.ConfigurationAdmin;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Runs the provider against a real OpenBao server, for example <code>bao server -dev -dev-tls</code>. The test sets up
 * the Transit key, the policy and the AppRole of the README with the root token.
 * <p>
 * Set <code>OPENBAO_TEST_ADDR</code> and <code>OPENBAO_TEST_ROOT_TOKEN</code>, and <code>OPENBAO_TEST_CACERT</code>
 * to the CA file of a TLS server. Without them, the test is skipped.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@EnabledIfEnvironmentVariable(named = "OPENBAO_TEST_ADDR", matches = ".+")
class OpenBaoServerTest {

    // the same policy as in the README
    private static final String POLICY = """
            path "secret/data/openhab/*" {
              capabilities = ["create", "read", "update", "patch", "delete"]
            }
            path "secret/metadata/openhab/*" {
              capabilities = ["read", "list", "delete"]
            }
            path "transit/encrypt/openhab" {
              capabilities = ["update"]
            }
            path "transit/decrypt/openhab" {
              capabilities = ["update"]
            }
            """;

    private final Map<String, byte[]> sealed = new ConcurrentHashMap<>();
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private @NonNullByDefault({}) HttpClient adminHttp;
    private @NonNullByDefault({}) OpenBaoClient admin;
    private @NonNullByDefault({}) String rootToken;
    private @NonNullByDefault({}) String url;
    private @Nullable String caCertificate;
    private @Nullable OpenBaoProvider provider;

    @BeforeEach
    void setUp() throws Exception {
        url = Objects.requireNonNull(System.getenv("OPENBAO_TEST_ADDR"));
        rootToken = Objects.requireNonNull(System.getenv("OPENBAO_TEST_ROOT_TOKEN"));
        String caFile = System.getenv("OPENBAO_TEST_CACERT");
        SslContextFactory.Client ssl = new SslContextFactory.Client();
        if (caFile != null) {
            String pem = Files.readString(Path.of(caFile));
            // the provider gets the PEM on one line, as a text field in the UI passes it
            caCertificate = pem.replace("\n", "");
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII))));
            ssl.setTrustStore(trustStore);
        }
        adminHttp = new HttpClient();
        adminHttp.setSslContextFactory(ssl);
        adminHttp.start();
        admin = new OpenBaoClient(adminHttp, URI.create(url), null);

        JsonObject transit = new JsonObject();
        transit.addProperty("type", "transit");
        admin.send("POST", "sys/mounts/transit", rootToken, transit);
        JsonObject key = new JsonObject();
        key.addProperty("derived", true);
        admin.send("POST", "transit/keys/openhab", rootToken, key);
        JsonObject approle = new JsonObject();
        approle.addProperty("type", "approle");
        admin.send("POST", "sys/auth/approle", rootToken, approle);
        JsonObject policy = new JsonObject();
        policy.addProperty("policy", POLICY);
        expectSuccess(admin.send("POST", "sys/policies/acl/openhab", rootToken, policy));
        JsonObject role = new JsonObject();
        JsonArray policies = new JsonArray();
        policies.add("openhab");
        role.add("token_policies", policies);
        role.addProperty("token_ttl", "1h");
        role.addProperty("token_max_ttl", "4h");
        role.addProperty("secret_id_num_uses", 0);
        expectSuccess(admin.send("POST", "auth/approle/role/openhab", rootToken, role));
        admin.send("DELETE", "secret/metadata/openhab/test", rootToken, null);
    }

    @AfterEach
    void tearDown() throws Exception {
        OpenBaoProvider current = provider;
        if (current != null) {
            current.deactivate();
        }
        executor.shutdownNow();
        adminHttp.stop();
    }

    private static void expectSuccess(Response response) {
        assertTrue(response.isSuccess(), response.failureMessage("set up OpenBao"));
    }

    private String roleId() throws Exception {
        Response response = admin.send("GET", "auth/approle/role/openhab/role-id", rootToken, null);
        expectSuccess(response);
        return OpenBaoClient.string(response.data(), "role_id");
    }

    private String wrappedSecretId() throws Exception {
        ContentResponse response = adminHttp.newRequest(url + "/v1/auth/approle/role/openhab/secret-id").method("POST")
                .headers(headers -> {
                    headers.put("X-Vault-Token", rootToken);
                    headers.put("X-Vault-Wrap-TTL", "5m");
                }).timeout(10, TimeUnit.SECONDS).send();
        assertEquals(200, response.getStatus(), response.getContentAsString());
        return JsonParser.parseString(response.getContentAsString()).getAsJsonObject().getAsJsonObject("wrap_info")
                .get("token").getAsString();
    }

    private OpenBaoProvider start(Map<String, Object> properties, ConfigurationAdmin configurationAdmin) {
        PlatformSecureStorage storage = new PlatformSecureStorage() {
            @Override
            public String getBackendId() {
                return "memory";
            }

            @Override
            public boolean isWritable() {
                return true;
            }

            @Override
            public Optional<byte[]> load(String name) {
                byte[] value = sealed.get(name);
                return value == null ? Optional.empty() : Optional.of(value.clone());
            }

            @Override
            public void store(String name, byte[] plaintext) {
                sealed.put(name, plaintext.clone());
            }
        };
        OpenBaoProvider started = new OpenBaoProvider(storage, configurationAdmin, executor, Clock.systemUTC(),
                properties, sslContextFactory -> {
                    HttpClient client = new HttpClient();
                    if (sslContextFactory != null) {
                        client.setSslContextFactory(sslContextFactory);
                    }
                    client.start();
                    return client;
                });
        provider = started;
        return started;
    }

    @Test
    void enrollmentKvAndTransitWorkWithARealServer() throws Exception {
        Map<String, Object> properties = new HashMap<>();
        properties.put("mode", "external");
        properties.put("url", url);
        properties.put("roleId", roleId());
        String ca = caCertificate;
        if (ca != null) {
            properties.put("caCertificate", ca);
        }
        Map<String, Object> withToken = new HashMap<>(properties);
        withToken.put("wrappingToken", wrappedSecretId());
        ConfigurationAdmin configurationAdmin = mock(ConfigurationAdmin.class);
        Configuration configuration = mock(Configuration.class);
        when(configurationAdmin.getConfiguration(OpenBaoProvider.CONFIGURATION_PID, null)).thenReturn(configuration);
        when(configuration.getProperties()).thenReturn(new Hashtable<>(withToken));

        OpenBaoProvider enrolling = start(withToken, configurationAdmin);
        verify(configuration, timeout(20_000)).update(any());
        enrolling.deactivate();
        assertTrue(sealed.containsKey(OpenBaoProvider.STORAGE_NAME));

        OpenBaoProvider bao = start(properties, configurationAdmin);
        assertTrue(bao.get("test/router").isEmpty());
        bao.putField("test/router", "s3cret".toCharArray());
        bao.putField("test/router#user", "admin".toCharArray());
        try (Secret secret = bao.get("test/router").orElseThrow()) {
            assertEquals("s3cret", new String(secret.get().orElseThrow()));
            assertEquals("admin", new String(secret.get("user").orElseThrow()));
        }
        List<SecretInfo> secrets = List.copyOf(bao.list());
        assertTrue(secrets.stream().anyMatch(info -> "test/router".equals(info.name()) && info.lastModified() != null),
                secrets.toString());
        bao.remove("test/router#user");
        try (Secret secret = bao.get("test/router").orElseThrow()) {
            assertEquals(Set.of("value"), secret.getFieldNames());
        }
        bao.remove("test/router");
        assertTrue(bao.get("test/router").isEmpty());

        Ciphertext ciphertext = bao.encrypt("pässwörd".toCharArray(), "hue:bridge:1/password");
        assertTrue(ciphertext.text().matches("vault:v[0-9]+:.+"), ciphertext.text());
        assertEquals("pässwörd", new String(bao.decrypt(ciphertext, "hue:bridge:1/password")));
        assertThrows(DecryptionException.class, () -> bao.decrypt(ciphertext, "hue:bridge:2/password"));

        Response refused = admin.send("POST", "transit/keys/openhab/rotate", loginToken(), null);
        assertEquals(403, refused.status(), "the policy of openHAB must not manage keys");
    }

    private String loginToken() throws Exception {
        String secretId = new String(Objects.requireNonNull(sealed.get(OpenBaoProvider.STORAGE_NAME)),
                StandardCharsets.UTF_8);
        return admin.login(roleId(), secretId).value();
    }
}
