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
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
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
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.InputStreamResponseListener;
import org.eclipse.jetty.client.ProxyConfiguration;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.openhab.core.OpenHAB;
import org.openhab.core.common.ThreadPoolManager;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.io.net.http.HttpClientFactory;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretLease;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretShape;
import org.openhab.core.secrets.SecretStoreUserManager;
import org.openhab.core.secrets.SystemdCredentialSetup;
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
class OpenBaoProvider implements SecretProvider, EncryptionProvider, SecretStoreUserManager {

    static final String CONFIGURATION_PID = "org.openhab.secrets.openbao";
    static final String PROVIDER_ID = "openbao";
    static final String STORAGE_NAME = "org.openhab.secrets.openbao";
    static final String CONFIG_WRAPPING_TOKEN = "wrappingToken";

    private static final String HTTP_CLIENT_NAME = "openbao";
    private static final String THREAD_POOL_NAME = "openbao";
    static final Pattern USER_NAME = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");
    private static final long DOWNLOAD_TIMEOUT_SECONDS = 60;
    private static final Pattern PEM_CERTIFICATE = Pattern
            .compile("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]*)-----END CERTIFICATE-----");

    private final Logger logger = LoggerFactory.getLogger(OpenBaoProvider.class);

    private final PlatformSecureStorage storage;
    private final ConfigurationAdmin configurationAdmin;
    private final @Nullable HttpClient httpClient;
    private final @Nullable OpenBaoSettings settings;
    private final @Nullable EmbeddedServer embedded;
    private final boolean embeddedMode;
    private final ExecutorService executor;
    private final Clock clock;

    private volatile @Nullable Future<?> enrollment;
    /** Not null while the state is {@link Ready} in external mode */
    private volatile @Nullable ServerCheck serverCheck;

    private volatile State state;
    private volatile boolean active = true;
    private volatile @Nullable Runnable readyListener;

    private sealed interface State permits Ready, Unavailable {
    }

    private record Ready(OpenBaoStore store) implements State {
    }

    /**
     * @param starting <code>true</code> if the state changes soon without help
     * @param notEnrolled <code>true</code> if only the secret_id is missing
     */
    private record Unavailable(String reason, boolean starting, boolean notEnrolled) implements State {
        Unavailable(String reason) {
            this(reason, false);
        }

        Unavailable(String reason, boolean starting) {
            this(reason, starting, false);
        }
    }

    OpenBaoProvider(PlatformSecureStorage storage, HttpClientFactory httpClientFactory,
            ConfigurationAdmin configurationAdmin, Map<String, Object> properties) {
        this(storage, configurationAdmin, ThreadPoolManager.getScheduledPool(ThreadPoolManager.THREAD_POOL_NAME_COMMON),
                Clock.systemUTC(), properties, sslContextFactory -> {
                    HttpClient client = httpClientFactory.createHttpClient(HTTP_CLIENT_NAME, sslContextFactory);
                    client.start();
                    return client;
                },
                new EmbeddedServer.Environment(Path.of(OpenHAB.getUserDataFolder(), "openbao"),
                        ThreadPoolManager.getScheduledPool(THREAD_POOL_NAME),
                        downloader(httpClientFactory.getCommonHttpClient()),
                        BaoBinary.platform(Objects.requireNonNullElse(System.getProperty("os.name"), ""),
                                Objects.requireNonNullElse(System.getProperty("os.arch"), "")),
                        System.getenv("PATH")));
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
        this(storage, configurationAdmin, executor, clock, properties, httpClients, null);
    }

    /**
     * @param environment what embedded mode needs, or <code>null</code> if embedded mode is not available
     */
    OpenBaoProvider(PlatformSecureStorage storage, ConfigurationAdmin configurationAdmin, ExecutorService executor,
            Clock clock, Map<String, Object> properties, HttpClientSupplier httpClients,
            EmbeddedServer.@Nullable Environment environment) {
        this.storage = storage;
        this.configurationAdmin = configurationAdmin;
        this.executor = executor;
        this.clock = clock;

        OpenBaoConfiguration config = new Configuration(properties).as(OpenBaoConfiguration.class);
        embeddedMode = OpenBaoConfiguration.MODE_EMBEDDED.equals(config.mode.trim());
        OpenBaoSettings checked = null;
        HttpClient started = null;
        Runnable enrollTask = null;
        EmbeddedServer server = null;
        State initial;
        try {
            if (embeddedMode) {
                if (environment == null) {
                    throw new IllegalArgumentException("Embedded mode is not available here.");
                }
                checked = OpenBaoSettings.embedded(config);
            } else if (OpenBaoConfiguration.MODE_EXTERNAL.equals(config.mode.trim())) {
                checked = OpenBaoSettings.of(config);
            } else {
                throw new IllegalArgumentException("The setting 'mode' must be 'external' or 'embedded'.");
            }
            // null in external mode
            ServerIdentity identity = embeddedMode ? ServerIdentity.create() : null;
            started = httpClients.create(
                    identity != null ? identity.clientSslContextFactory() : sslContextFactory(checked.caCertificate()));
            if (checked.isLoopback()) {
                // a proxy from the system properties would receive the token and the secrets of a server on this host
                ProxyConfiguration proxies = started.getProxyConfiguration();
                List.copyOf(proxies.getProxies()).forEach(proxies::removeProxy);
            }
            OpenBaoClient client = new OpenBaoClient(started, checked.serverUri(), checked.namespace());
            String wrappingToken = config.wrappingToken.trim();
            if (environment != null && identity != null) {
                initial = new Unavailable("The embedded OpenBao server is starting", true);
                server = new EmbeddedServer(environment, storage, checked, config.baoPath, config.webUi, identity,
                        started, clock, new EmbeddedServer.Listener() {
                            @Override
                            public void ready(OpenBaoStore store) {
                                setState(new Ready(store));
                            }

                            @Override
                            public void announceReady() {
                                notifyReady();
                            }

                            @Override
                            public void resetting() {
                                setState(new Unavailable("The embedded OpenBao server is being reset.", true));
                            }

                            @Override
                            public void unavailable(String reason) {
                                if (state instanceof Unavailable last && last.reason().equals(reason)) {
                                    // each retry reports again, so only the first report is a warning
                                    logger.debug("{}", reason);
                                    return;
                                }
                                setState(OpenBaoProvider.this.unavailable(reason));
                            }
                        });
            } else if (!wrappingToken.isEmpty()) {
                if (storage.isWritable()) {
                    initial = new Unavailable("openHAB is enrolling with OpenBao", true);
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
        this.embedded = server;
        if (!embeddedMode && initial instanceof Ready ready) {
            startServerCheck(ready.store());
        }
        if (enrollTask != null) {
            // submitted last, so that the task cannot see a state that the constructor still replaces
            enrollment = executor.submit(enrollTask);
        }
        if (server != null) {
            server.start();
        }
    }

    /**
     * Sets the listener that is called each time the provider becomes ready after its creation. It is called without a
     * lock, on the thread that made the provider ready.
     */
    void setReadyListener(Runnable listener) {
        readyListener = listener;
    }

    private void startServerCheck(OpenBaoStore store) {
        ServerCheck check = new ServerCheck(store, executor, clock);
        serverCheck = check;
        check.start();
    }

    private void notifyReady() {
        Runnable listener = readyListener;
        if (active && listener != null) {
            listener.run();
        }
    }

    /**
     * Stops the enrollment and the HTTP client. The provider then refuses every request.
     */
    void deactivate() {
        State last;
        synchronized (this) {
            active = false;
            last = state;
            state = new Unavailable("The OpenBao add-on is stopped");
        }
        if (last instanceof Ready ready) {
            ready.store().close(executor);
        }
        EmbeddedServer server = embedded;
        if (server != null) {
            // outside the lock: the server calls back into setState
            server.stop();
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
    public Set<SecretShape> getShapes() {
        // the KV engine stores any fields
        return Set.of(SecretShape.VALUE, SecretShape.LOGIN, SecretShape.KEY_PAIR, SecretShape.FIELDS);
    }

    @Override
    public Set<SecretShape> getLeasedShapes() {
        // the embedded server has no engine that creates logins. A database can also give a certificate to a user.
        return embeddedMode ? Set.of() : Set.of(SecretShape.LOGIN, SecretShape.FIELDS);
    }

    @Override
    public Optional<Secret> get(String name) throws SecretProviderException {
        SecretName parsed;
        try {
            if (name.startsWith(LeasePath.PREFIX)) {
                LeasePath path = LeasePath.parse(name);
                if (embeddedMode) {
                    throw new IllegalArgumentException(
                            "The secret '" + name + "' needs the external mode of the OpenBao add-on.");
                }
                return store().get(path);
            }
            parsed = SecretName.parse(name);
        } catch (IllegalArgumentException e) {
            logger.debug("{}", e.getMessage());
            return Optional.empty();
        }
        return store().get(parsed);
    }

    @Override
    public Optional<SecretLease> renew(SecretLease lease) throws SecretProviderException {
        return store().renew(lease);
    }

    @Override
    public void release(SecretLease lease) throws SecretProviderException {
        store().release(lease);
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
    public void put(String name, Secret secret) throws SecretProviderException {
        store().put(SecretName.parse(name), secret);
    }

    /**
     * Sets a field of a secret, and keeps its other fields.
     *
     * @param name the name, optionally with a field after <code>#</code>. Without a field, this sets the field
     *            <code>value</code>.
     * @param value the value. The caller clears the array after the call.
     */
    void putField(String name, char[] value) throws SecretProviderException {
        store().putField(SecretName.parse(name), value);
    }

    @Override
    public void remove(String name) throws SecretProviderException {
        store().remove(SecretName.parse(name));
    }

    @Override
    public Optional<URI> getManagementUrl() {
        OpenBaoSettings current = settings;
        // the web UI of the embedded server listens only on 127.0.0.1, so a link from another computer would fail
        return current == null || embedded != null ? Optional.empty() : Optional.of(current.managementUri());
    }

    /**
     * @return the state of the server, for the user. The recovery key of an external server is not known here, so it
     *         counts as shown.
     */
    EncryptionKeyState getKeyState() {
        // hardware or the software backend seals the login of openHAB, and the unseal key of the embedded server
        String protection = storage.getBackendId();
        State current = state;
        EmbeddedServer server = embedded;
        ServerCheck check = serverCheck;
        if (current instanceof Ready && check != null) {
            ServerCheck.Result result = check.getResult();
            if (result == null) {
                return new EncryptionKeyState(null, false, false, null, null, false, true, protection, null);
            }
            String problem = result.problem();
            if (problem != null) {
                return new EncryptionKeyState(null, false, false, problem,
                        result.loginRefused() ? enrollmentCommands() : null, false, false, protection, null);
            }
        }
        if (current instanceof Ready ready) {
            return new EncryptionKeyState(keyId(ready.store().roleId()), server == null || !server.hasRecoveryKey(),
                    false, null, null, false, false, protection, null);
        }
        if (current instanceof Unavailable unavailable && !unavailable.starting()) {
            String commands = null;
            if (unavailable.notEnrolled()) {
                commands = enrollmentCommands();
            } else if (embeddedMode && isKeyMissing()) {
                commands = SystemdCredentialSetup.getCommands(storage, EmbeddedKey.STORAGE_NAME, "secrets-openbao");
            }
            // a missing key is a step that remains, and not a fault
            return new EncryptionKeyState(null, false, false, commands != null ? null : unavailable.reason(), commands,
                    false, false, protection, null);
        }
        return new EncryptionKeyState(null, false, false, null, null, false, true, protection, null);
    }

    private @Nullable String enrollmentCommands() {
        return SystemdCredentialSetup.getCommandsForValue(storage, STORAGE_NAME, "secrets-openbao-login", "secret_id");
    }

    private boolean isKeyMissing() {
        try {
            Optional<byte[]> key = storage.load(EmbeddedKey.STORAGE_NAME);
            key.ifPresent(bytes -> Arrays.fill(bytes, (byte) 0));
            return key.isEmpty();
        } catch (PlatformKeyException e) {
            return false;
        }
    }

    // a reset creates a new role, so its id tells two servers apart. The hash keeps the id itself out of the UI.
    private static String keyId(String roleId) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(roleId.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 4);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every Java has SHA-256
        }
    }

    /**
     * Returns the recovery key of the embedded server once, and deletes it.
     *
     * @return the recovery key, or an empty {@link Optional} if it was already shown
     * @throws EmbeddedException if the add-on does not run in embedded mode, or the server is not running
     */
    Optional<String> takeRecoveryKey() throws EmbeddedException, IOException {
        EmbeddedServer server = embedded;
        if (server == null) {
            throw new EmbeddedException("The OpenBao add-on does not run in embedded mode.");
        }
        return server.takeRecoveryKey();
    }

    /**
     * Deletes every secret of the embedded server, and starts it again with an empty OpenBao.
     *
     * @throws EmbeddedException if the add-on does not run in embedded mode
     */
    void reset() throws EmbeddedException, IOException {
        EmbeddedServer server = embedded;
        if (server == null) {
            throw new EmbeddedException("The OpenBao add-on does not run in embedded mode.");
        }
        server.reset();
    }

    /**
     * Sets the password of a person who logs in to the web UI of the embedded server. The administrator of an external
     * server adds people there.
     */
    @Override
    public void setUserPassword(String user, char[] password) throws SecretProviderException {
        // the name becomes a part of the path of a request
        if (!USER_NAME.matcher(user).matches()) {
            throw new IllegalArgumentException(
                    "A user name has up to 64 lowercase letters, digits, dots, hyphens and underscores, and starts with a letter or digit.");
        }
        if (embedded == null) {
            throw new SecretProviderException(
                    "The OpenBao add-on does not run in embedded mode. Add users on your server.");
        }
        store().setUserPassword(user, password);
    }

    @Override
    public Ciphertext encrypt(char[] plaintext, String context) throws SecretProviderException {
        return new Ciphertext(store().encrypt(plaintext, context));
    }

    @Override
    public char[] decrypt(Ciphertext ciphertext, String context) throws SecretProviderException {
        return store().decrypt(ciphertext.text(), context);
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
                            + "'.",
                    false, true);
        }
        byte[] bytes = loaded.get();
        String secretId;
        try {
            secretId = new String(bytes, StandardCharsets.UTF_8).strip();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return new Ready(
                new OpenBaoStore(client, new AppRoleTokens(client, checked.roleId(), secretId, clock), checked, clock));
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
        if (stored instanceof Ready ready) {
            logger.warn("{}", fallBackWarning(reason));
            startServerCheck(ready.store());
            setState(stored);
            notifyReady();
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

    /**
     * Downloads with the shared HTTP client of openHAB, which follows redirects and uses the configured proxy.
     */
    static BaoBinary.Downloader downloader(HttpClient client) {
        return (uri, target) -> {
            InputStreamResponseListener listener = new InputStreamResponseListener();
            client.newRequest(uri).followRedirects(true).idleTimeout(DOWNLOAD_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                    .send(listener);
            org.eclipse.jetty.client.Response response;
            try {
                response = listener.get(DOWNLOAD_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("The download of " + uri + " was interrupted", e);
            } catch (TimeoutException | ExecutionException e) {
                throw new IOException("Cannot download " + uri + ": " + e.getMessage(), e);
            }
            try (InputStream in = listener.getInputStream()) {
                if (response.getStatus() != 200) {
                    throw new IOException("Cannot download " + uri + " (HTTP status " + response.getStatus() + ")");
                }
                Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
            }
        };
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
        return ServerIdentity.trustOnly(certificates);
    }
}
