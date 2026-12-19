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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Dictionary;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.ProxyConfiguration;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.openhab.core.common.ThreadPoolManager;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.io.net.http.HttpClientFactory;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.osgi.service.cm.ConfigurationAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Provides <code>${SECRET:}</code> values from the KV engine of OpenBao, and <code>${ENCRYPTED:}</code> values with its
 * Transit engine.
 * <p>
 * openHAB logs in with an AppRole. The secret_id is sealed with the {@link PlatformSecureStorage}.
 * {@link OpenBaoComponent}
 * creates the provider and registers it as a service.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoProvider implements SecretProvider, EncryptionProvider {

    static final String CONFIGURATION_PID = "org.openhab.secrets.openbao";
    static final String PROVIDER_ID = "openbao";
    static final String STORAGE_NAME = "org.openhab.secrets.openbao";
    static final String CONFIG_WRAPPING_TOKEN = "wrappingToken";

    private static final String HTTP_CLIENT_NAME = "openbao";
    private static final Pattern PEM_CERTIFICATE = Pattern
            .compile("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]*)-----END CERTIFICATE-----");

    private final Logger logger = LoggerFactory.getLogger(OpenBaoProvider.class);

    private final PlatformSecureStorage storage;
    private final ConfigurationAdmin configurationAdmin;
    private final @Nullable HttpClient httpClient;
    private final @Nullable OpenBaoSettings settings;

    private volatile @Nullable Future<?> enrollment;

    private volatile State state;
    private volatile boolean active = true;

    private sealed interface State permits Ready, Unavailable {
    }

    private record Ready(OpenBaoStore store) implements State {
    }

    private record Unavailable(String reason) implements State {
    }

    OpenBaoProvider(PlatformSecureStorage storage, HttpClientFactory httpClientFactory,
            ConfigurationAdmin configurationAdmin, Map<String, Object> properties) {
        this(storage, configurationAdmin, ThreadPoolManager.getScheduledPool(ThreadPoolManager.THREAD_POOL_NAME_COMMON),
                Clock.systemUTC(), properties, sslContextFactory -> {
                    HttpClient client = httpClientFactory.createHttpClient(HTTP_CLIENT_NAME, sslContextFactory);
                    client.start();
                    return client;
                });
    }

    /**
     * Creates and starts an HTTP client.
     */
    @FunctionalInterface
    interface HttpClientSupplier {
        HttpClient create(SslContextFactory.@Nullable Client sslContextFactory) throws Exception;
    }

    OpenBaoProvider(PlatformSecureStorage storage, ConfigurationAdmin configurationAdmin, ExecutorService executor,
            Clock clock, Map<String, Object> properties, HttpClientSupplier httpClients) {
        this.storage = storage;
        this.configurationAdmin = configurationAdmin;

        OpenBaoConfiguration config = new Configuration(properties).as(OpenBaoConfiguration.class);
        OpenBaoSettings checked = null;
        HttpClient started = null;
        Runnable enrollTask = null;
        State initial;
        try {
            checked = OpenBaoSettings.of(config);
            started = httpClients.create(sslContextFactory(checked.caCertificate()));
            if (checked.isLoopback()) {
                // a proxy from the system properties would receive the token and the secrets of a plain http server
                ProxyConfiguration proxies = started.getProxyConfiguration();
                List.copyOf(proxies.getProxies()).forEach(proxies::removeProxy);
            }
            OpenBaoClient client = new OpenBaoClient(started, checked.serverUri(), checked.namespace());
            String wrappingToken = config.wrappingToken.trim();
            if (!wrappingToken.isEmpty()) {
                if (storage.isWritable()) {
                    initial = new Unavailable("openHAB is enrolling with OpenBao");
                    OpenBaoSettings enrolled = checked;
                    enrollTask = () -> enroll(client, enrolled, clock, wrappingToken);
                } else {
                    initial = unavailable("The platform secure storage '" + storage.getBackendId()
                            + "' is read-only, so openHAB cannot store a secret_id from a wrapping token. Remove the "
                            + "wrapping token and seal the secret_id as the credential '" + STORAGE_NAME + "'.");
                }
            } else {
                initial = load(client, checked, clock);
                if (initial instanceof Unavailable unavailable) {
                    logger.warn("{}", unavailable.reason());
                }
            }
        } catch (IllegalArgumentException | GeneralSecurityException | IOException e) {
            initial = unavailable("The configuration of the OpenBao add-on is not valid: " + e.getMessage());
        } catch (Exception e) {
            initial = unavailable("Cannot start the HTTP client for OpenBao: " + e.getMessage());
        }
        this.settings = checked;
        this.httpClient = started;
        this.state = initial;
        if (enrollTask != null) {
            // submitted last, so that the task cannot see a state that the constructor still replaces
            enrollment = executor.submit(enrollTask);
        }
    }

    /**
     * Stops the enrollment and the HTTP client. The provider then refuses every request.
     */
    void deactivate() {
        synchronized (this) {
            active = false;
            state = new Unavailable("The OpenBao add-on is stopped");
        }
        Future<?> running = enrollment;
        if (running != null) {
            // not interrupted: the enrollment may be updating the configuration, which restarts this component
            running.cancel(false);
        }
        HttpClient client = httpClient;
        if (client != null) {
            try {
                client.stop();
            } catch (Exception e) {
                logger.debug("Cannot stop the HTTP client for OpenBao: {}", e.getMessage());
            }
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Optional<char[]> get(String name) throws SecretProviderException {
        SecretName parsed;
        try {
            parsed = SecretName.parse(name);
        } catch (IllegalArgumentException e) {
            logger.debug("{}", e.getMessage());
            return Optional.empty();
        }
        return store().get(parsed);
    }

    @Override
    public Collection<SecretInfo> list() throws SecretProviderException {
        return store().list();
    }

    @Override
    public boolean isWritable() {
        return true;
    }

    @Override
    public void put(String name, char[] value) throws SecretProviderException {
        store().put(SecretName.parse(name), value);
    }

    @Override
    public void remove(String name) throws SecretProviderException {
        store().remove(SecretName.parse(name));
    }

    @Override
    public Optional<URI> getManagementUrl() {
        OpenBaoSettings current = settings;
        return current == null ? Optional.empty() : Optional.of(current.managementUri());
    }

    @Override
    public String encrypt(char[] plaintext, String context) throws SecretProviderException {
        return store().encrypt(plaintext, context);
    }

    @Override
    public char[] decrypt(String ciphertext, String context) throws SecretProviderException {
        return store().decrypt(ciphertext, context);
    }

    private OpenBaoStore store() throws SecretProviderException {
        State current = state;
        if (current instanceof Ready ready) {
            return ready.store();
        }
        throw new SecretProviderException(((Unavailable) current).reason());
    }

    // OpenBao answers an expired token and a token that somebody already unwrapped in the same way
    static final String UNWRAP_ADVICE = "A wrapping token in a configuration file stays there after openHAB uses it, "
            + "so remove it from the file. If openHAB did not use this token, somebody else may have unwrapped the "
            + "secret_id: revoke all secret_id values of the role, and enroll again with a new wrapping token.";

    private State load(OpenBaoClient client, OpenBaoSettings checked, Clock clock) {
        Optional<byte[]> loaded;
        try {
            loaded = storage.load(STORAGE_NAME);
        } catch (PlatformKeyException e) {
            return new Unavailable("Cannot load the secret_id for OpenBao: " + e.getMessage());
        }
        if (loaded.isEmpty()) {
            return new Unavailable(storage.isWritable()
                    ? "openHAB is not enrolled with OpenBao. Enter a wrapping token in the settings of the add-on."
                    : "openHAB is not enrolled with OpenBao. Seal the secret_id as the credential '" + STORAGE_NAME
                            + "'.");
        }
        byte[] bytes = loaded.get();
        String secretId;
        try {
            secretId = new String(bytes, StandardCharsets.UTF_8).strip();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return new Ready(
                new OpenBaoStore(client, new AppRoleTokens(client, checked.roleId(), secretId, clock), checked));
    }

    private void enroll(OpenBaoClient client, OpenBaoSettings checked, Clock clock, String wrappingToken) {
        String secretId;
        try {
            secretId = client.unwrapSecretId(wrappingToken);
        } catch (SecretProviderException e) {
            fallBack("The enrollment with OpenBao failed: " + sentence(e.getMessage()) + " " + UNWRAP_ADVICE, client,
                    checked, clock);
            return;
        }
        try {
            // a secret_id that cannot log in must not replace one that can
            client.revokeSelf(client.login(checked.roleId(), secretId).value());
            if (!active) {
                return;
            }
            byte[] bytes = secretId.getBytes(StandardCharsets.UTF_8);
            try {
                storage.store(STORAGE_NAME, bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
            logger.info("openHAB is enrolled with OpenBao, and the secret_id is sealed with '{}'",
                    storage.getBackendId());
            removeWrappingToken();
        } catch (SecretProviderException e) {
            fallBack("The enrollment with OpenBao failed: " + e.getMessage(), client, checked, clock);
        } catch (PlatformKeyException e) {
            fallBack("Cannot store the secret_id for OpenBao: " + e.getMessage(), client, checked, clock);
        } catch (IOException e) {
            fallBack("Cannot remove the wrapping token from the configuration: " + e.getMessage(), client, checked,
                    clock);
        }
    }

    // A wrapping token in a configuration file comes back at each start, after it was used. A stored secret_id then
    // still works.
    private void fallBack(String reason, OpenBaoClient client, OpenBaoSettings checked, Clock clock) {
        State stored = load(client, checked, clock);
        if (stored instanceof Ready) {
            logger.warn("{}", fallBackWarning(reason));
            setState(stored);
        } else {
            setState(unavailable(reason));
        }
    }

    /**
     * The warning when the enrollment failed and a stored secret_id still works.
     */
    static String fallBackWarning(String reason) {
        return sentence(reason) + " openHAB uses the stored secret_id. Remove the wrapping token from the settings.";
    }

    private static String sentence(@Nullable String text) {
        String stripped = text == null ? "" : text.strip();
        return stripped.endsWith(".") ? stripped : stripped + ".";
    }

    private synchronized void setState(State newState) {
        if (active) {
            state = newState;
        }
    }

    // Updating the configuration restarts this component, which then loads the stored secret_id
    private void removeWrappingToken() throws IOException {
        if (!active) {
            return;
        }
        org.osgi.service.cm.Configuration configuration = configurationAdmin.getConfiguration(CONFIGURATION_PID, null);
        Dictionary<String, Object> properties = configuration.getProperties();
        if (properties != null && Collections.list(properties.keys()).contains(CONFIG_WRAPPING_TOKEN)) {
            properties.remove(CONFIG_WRAPPING_TOKEN);
            configuration.update(properties);
        }
    }

    private Unavailable unavailable(String reason) {
        if (active) {
            logger.warn("{}", reason);
        }
        return new Unavailable(reason);
    }

    private static SslContextFactory.@Nullable Client sslContextFactory(@Nullable String caCertificate)
            throws GeneralSecurityException, IOException {
        if (caCertificate == null) {
            return null;
        }
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        List<Certificate> certificates = new ArrayList<>();
        Matcher block = PEM_CERTIFICATE.matcher(caCertificate);
        while (block.find()) {
            // a text field or a .cfg file keeps the PEM on one line, which CertificateFactory refuses
            byte[] der;
            try {
                der = Base64.getMimeDecoder().decode(block.group(1));
            } catch (IllegalArgumentException e) {
                throw new CertificateException("The setting 'caCertificate' holds a certificate that is not base64.");
            }
            certificates.add(certificateFactory.generateCertificate(new ByteArrayInputStream(der)));
        }
        if (certificates.isEmpty()) {
            throw new CertificateException("The setting 'caCertificate' holds no PEM certificate.");
        }
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        int index = 0;
        for (Certificate certificate : certificates) {
            trustStore.setCertificateEntry("ca" + index++, certificate);
        }
        SslContextFactory.Client factory = new SslContextFactory.Client();
        factory.setTrustStore(trustStore);
        factory.setEndpointIdentificationAlgorithm("HTTPS");
        return factory;
    }
}
