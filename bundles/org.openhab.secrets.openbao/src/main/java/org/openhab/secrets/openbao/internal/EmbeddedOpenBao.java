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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

/**
 * Embedded mode: the add-on runs an OpenBao server on 127.0.0.1 and keeps its data in <code>userdata/openbao</code>.
 * <ul>
 * <li>On the first start, the add-on initializes OpenBao with one unseal key, creates the KV and Transit engines and
 * an AppRole for openHAB, and revokes the root token. It keeps the unseal key and the AppRole credentials in a file
 * encrypted with the {@link EmbeddedKey}, which the hardware seals. It keeps a second copy of the unseal key, the
 * recovery key, until an admin shows it once with the console command.</li>
 * <li>On every start, it unseals OpenBao with the stored unseal key, without a person.</li>
 * </ul>
 * The root token is stored, encrypted, only until the setup finishes, so a setup that an openHAB stop interrupts
 * continues at the next start. If openHAB stops before it has saved the keys, they are lost, but the server is still
 * empty. Then the next start begins again with a new server.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class EmbeddedOpenBao {

    static final String STATE_FILE = "state.sealed";
    static final String RECOVERY_FILE = "recovery.sealed";
    /** Exists from the moment before OpenBao creates its keys until openHAB saved them */
    static final String MARKER_FILE = "initializing";
    static final String DATA_FOLDER = "data";
    static final String ROLE = "openhab";
    static final String POLICY = "openhab";
    static final String PEOPLE_POLICY = "people";
    static final String AUDIT_FILE = "audit.log";
    static final String BIN_FOLDER = "bin";

    static final String STATE_PURPOSE = "state of the embedded OpenBao server";
    private static final String RECOVERY_PURPOSE = "recovery key of the embedded OpenBao server";
    private static final Duration READY_TIMEOUT = Duration.ofSeconds(60);
    private static final Duration INIT_TIMEOUT = Duration.ofMinutes(2);
    private static final Duration POLL_INTERVAL = Duration.ofMillis(250);
    private static final Gson GSON = new Gson();

    /**
     * The sealed state. The root token exists only while the setup has not finished.
     */
    static class State {
        @Nullable
        String unsealKey;
        @Nullable
        String rootToken;
        @Nullable
        String roleId;
        @Nullable
        String secretId;
    }

    /**
     * The credentials of the AppRole for openHAB.
     */
    record Credentials(String roleId, String secretId) {
        @Override
        public String toString() {
            return "Credentials[roleId=" + roleId + ", secretId=***]";
        }
    }

    private final Logger logger = LoggerFactory.getLogger(EmbeddedOpenBao.class);

    private final Path directory;
    private final OpenBaoSettings settings;
    private final OpenBaoClient client;
    private final Clock clock;

    /**
     * @param directory the data folder, for example <code>userdata/openbao</code>
     * @param settings the settings of embedded mode. Their role ID is not used.
     * @param httpClient a started HTTP client without a proxy
     */
    EmbeddedOpenBao(Path directory, OpenBaoSettings settings, HttpClient httpClient, Clock clock) {
        this.directory = directory;
        this.settings = settings;
        this.client = new OpenBaoClient(httpClient, settings.serverUri(), null);
        this.clock = clock;
    }

    OpenBaoClient client() {
        return client;
    }

    /**
     * Initializes or unseals the running server, and sets up the engines and the AppRole if needed.
     *
     * @param isRunning whether the server that openHAB started still runs
     * @param onAnswer called when the server has answered, so it has loaded its TLS key
     * @return the credentials of the AppRole for openHAB
     */
    Credentials open(EmbeddedKey key, BooleanSupplier isRunning, Runnable onAnswer)
            throws EmbeddedException, OpenBaoException, IOException {
        int status = waitForServer(isRunning);
        onAnswer.run();
        Path stateFile = directory.resolve(STATE_FILE);
        State state;
        if (status == 501) {
            state = initialize(key, stateFile);
        } else {
            state = parse(readState(directory, key).orElseThrow(() -> new EmbeddedException(
                    "OpenBao in " + directory + " is initialized, but openHAB has no key for it. Restore " + STATE_FILE
                            + " from the backup that holds this data, or run 'openhab:openbao reset' in the console"
                            + " to start with an empty OpenBao.")));
        }
        String unsealKey = required(state.unsealKey, "unseal key");
        finishInitialization(key, unsealKey);
        if (status != 200 && status != 429) {
            unseal(unsealKey);
        }
        waitForActive();
        if (state.rootToken != null || state.roleId == null || state.secretId == null) {
            setUp(state, key, stateFile);
        }
        return new Credentials(required(state.roleId, "role ID"), required(state.secretId, "secret_id"));
    }

    /**
     * @return the recovery key, if the admin did not take it yet
     */
    Optional<String> recoveryKey(EmbeddedKey key) throws EmbeddedException, IOException {
        Optional<byte[]> bytes = key.readFile(directory.resolve(RECOVERY_FILE), RECOVERY_PURPOSE);
        if (bytes.isEmpty()) {
            return Optional.empty();
        }
        try {
            return Optional.of(new String(bytes.get(), StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(bytes.get(), (byte) 0);
        }
    }

    void deleteRecoveryKey() throws IOException {
        Files.deleteIfExists(directory.resolve(RECOVERY_FILE));
    }

    boolean hasRecoveryKey() {
        return Files.exists(directory.resolve(RECOVERY_FILE));
    }

    private State initialize(EmbeddedKey key, Path stateFile) throws EmbeddedException, OpenBaoException, IOException {
        if (Files.exists(stateFile)) {
            throw new EmbeddedException("OpenBao in " + directory + " is not initialized, but " + STATE_FILE
                    + " exists. Delete the folder " + directory + " to start with an empty OpenBao.");
        }
        JsonObject body = new JsonObject();
        // one key: the add-on needs every share to unseal, so more shares would only be more copies on one disk
        body.addProperty("secret_shares", 1);
        body.addProperty("secret_threshold", 1);
        Path marker = directory.resolve(MARKER_FILE);
        Files.deleteIfExists(marker);
        EmbeddedKey.createOwnerOnly(marker);
        // the keys exist only in this answer, so a timeout would lose them. A new Raft node first waits for its
        // leader election, which takes about 10 seconds even on a fast host.
        Response response = client.send("PUT", "sys/init", null, body, INIT_TIMEOUT);
        if (!response.isSuccess()) {
            throw response.failure("initialize OpenBao");
        }
        JsonObject json = response.json();
        State state = new State();
        state.unsealKey = firstKey(json);
        state.rootToken = json == null ? null : OpenBaoClient.string(json, "root_token");
        // the state goes to disk before anything else, because the keys exist nowhere else
        save(key, stateFile, state);
        logger.info("Initialized the embedded OpenBao server. Show its recovery key in the Main UI under "
                + "Settings, Secrets, and keep it offline.");
        return state;
    }

    /**
     * Saves the recovery key, also if an earlier start stopped before that. The marker must be gone before anyone can
     * store a secret, because {@link #discardLostSetup(Path)} deletes the data if the marker is there without a state.
     */
    private void finishInitialization(EmbeddedKey key, String unsealKey) throws EmbeddedException, IOException {
        Path marker = directory.resolve(MARKER_FILE);
        if (Files.exists(marker)) {
            key.writeFile(directory.resolve(RECOVERY_FILE), RECOVERY_PURPOSE,
                    unsealKey.getBytes(StandardCharsets.UTF_8));
            Files.delete(marker);
        }
    }

    /**
     * Deletes the data of a server that openHAB initialized without saving its keys. Nobody can open this data, and
     * it holds no secrets, because nothing can be stored before the keys are saved. The server must not run.
     *
     * @return <code>true</code> if there was such data
     */
    static boolean discardLostSetup(Path directory) throws IOException {
        Path marker = directory.resolve(MARKER_FILE);
        if (!Files.exists(marker) || Files.exists(directory.resolve(STATE_FILE))) {
            return false;
        }
        deleteData(directory.resolve(DATA_FOLDER));
        Files.delete(marker);
        return true;
    }

    private void unseal(String unsealKey) throws OpenBaoException {
        JsonObject body = new JsonObject();
        body.addProperty("key", unsealKey);
        Response response = client.send("PUT", "sys/unseal", null, body);
        if (!response.isSuccess()) {
            throw response.failure("unseal OpenBao");
        }
        JsonObject json = response.json();
        JsonElement sealed = json == null ? null : json.get("sealed");
        if (sealed != null && sealed.isJsonPrimitive() && sealed.getAsBoolean()) {
            throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "OpenBao is still sealed after the unseal key");
        }
    }

    // Each step accepts a result that an earlier, interrupted setup left
    private void setUp(State state, EmbeddedKey key, Path stateFile)
            throws EmbeddedException, OpenBaoException, IOException {
        String token = state.rootToken;
        if (token == null) {
            throw new EmbeddedException("The embedded OpenBao server has no AppRole for openHAB, and the root token "
                    + "is already revoked. Delete the folder " + directory + " to start with an empty OpenBao.");
        }
        mount(token, settings.kvMount(), "kv", true);
        mount(token, settings.transitMount(), "transit", false);
        JsonObject transitKey = new JsonObject();
        transitKey.addProperty("derived", true);
        expect(client.send("POST", settings.transitMount() + "/keys/" + settings.transitKey(), token, transitKey),
                "create the Transit key");
        JsonObject approle = new JsonObject();
        approle.addProperty("type", "approle");
        Response enabled = client.send("POST", "sys/auth/approle", token, approle);
        if (!enabled.isSuccess() && !isInUse(enabled)) {
            throw enabled.failure("enable AppRole");
        }
        JsonObject userpass = new JsonObject();
        userpass.addProperty("type", "userpass");
        Response people = client.send("POST", "sys/auth/userpass", token, userpass);
        if (!people.isSuccess() && !isInUse(people)) {
            throw people.failure("enable the user name and password login");
        }
        JsonObject peoplePolicy = new JsonObject();
        peoplePolicy.addProperty("policy", peoplePolicy(settings));
        expect(client.send("POST", "sys/policies/acl/" + PEOPLE_POLICY, token, peoplePolicy),
                "write the policy for people");
        JsonObject policy = new JsonObject();
        policy.addProperty("policy", policy(settings));
        expect(client.send("POST", "sys/policies/acl/" + POLICY, token, policy), "write the policy");
        JsonObject role = new JsonObject();
        JsonArray policies = new JsonArray();
        policies.add(POLICY);
        role.add("token_policies", policies);
        role.addProperty("token_ttl", "1h");
        role.addProperty("token_max_ttl", "4h");
        role.addProperty("secret_id_num_uses", 0);
        role.addProperty("secret_id_ttl", "0");
        // the server listens only on the loopback address, so a login from anywhere else is a mistake
        JsonArray loopback = new JsonArray();
        loopback.add("127.0.0.1/32");
        role.add("secret_id_bound_cidrs", loopback);
        role.add("token_bound_cidrs", loopback);
        expect(client.send("POST", "auth/approle/role/" + ROLE, token, role), "create the AppRole");

        Response roleId = client.send("GET", "auth/approle/role/" + ROLE + "/role-id", token, null);
        expect(roleId, "read the role ID");
        Response secretId = client.send("POST", "auth/approle/role/" + ROLE + "/secret-id", token, null);
        expect(secretId, "create a secret_id");
        String newRoleId = OpenBaoClient.string(roleId.data(), "role_id");
        String newSecretId = OpenBaoClient.string(secretId.data(), "secret_id");
        // a secret_id that cannot log in must not replace the root token
        client.revokeSelf(client.login(newRoleId, newSecretId).value());
        state.roleId = newRoleId;
        state.secretId = newSecretId;
        save(key, stateFile, state);

        Response revoked = client.send("POST", "auth/token/revoke-self", token, null);
        if (!revoked.isSuccess() && revoked.status() != 403) {
            throw revoked.failure("revoke the root token");
        }
        state.rootToken = null;
        save(key, stateFile, state);
        logger.info("Set up the embedded OpenBao server for openHAB, and revoked its root token");
    }

    static String policy(OpenBaoSettings settings) {
        String prefix = settings.kvPathPrefix().isEmpty() ? "" : settings.kvPathPrefix() + "/";
        return """
                path "%1$s/data/%2$s*" {
                  capabilities = ["create", "read", "update", "patch", "delete"]
                }
                path "%1$s/metadata/%2$s*" {
                  capabilities = ["read", "list", "delete"]
                }
                path "%3$s/encrypt/%4$s" {
                  capabilities = ["update"]
                }
                path "%3$s/decrypt/%4$s" {
                  capabilities = ["update"]
                }
                # OpenBao compares a list parameter as a whole, so the allowed value is the list ["%5$s"]
                path "auth/userpass/users/*" {
                  capabilities = ["create", "update"]
                  allowed_parameters = {
                    "password"       = []
                    "token_policies" = [["%5$s"], "%5$s"]
                  }
                }
                """.formatted(settings.kvMount(), prefix, settings.transitMount(), settings.transitKey(),
                PEOPLE_POLICY);
    }

    /**
     * The policy of the people who log in to the web UI. It allows no more than the policy of openHAB, except that it
     * lists the top level of the KV engine for the web UI, and it cannot decrypt, because only openHAB decrypts.
     */
    static String peoplePolicy(OpenBaoSettings settings) {
        String prefix = settings.kvPathPrefix().isEmpty() ? "" : settings.kvPathPrefix() + "/";
        return """
                path "%1$s/data/%2$s*" {
                  capabilities = ["create", "read", "update", "patch", "delete"]
                }
                path "%1$s/metadata/%2$s*" {
                  capabilities = ["read", "list", "delete"]
                }
                path "%1$s/metadata/" {
                  capabilities = ["list"]
                }
                path "%3$s/encrypt/%4$s" {
                  capabilities = ["update"]
                }
                """.formatted(settings.kvMount(), prefix, settings.transitMount(), settings.transitKey());
    }

    /**
     * Deletes the data folder for a reset, except the folder of the downloaded program.
     */
    static void deleteData(Path directory) throws IOException {
        if (!Files.isDirectory(directory)) {
            return;
        }
        List<Path> paths;
        try (Stream<Path> walk = Files.walk(directory)) {
            paths = walk.filter(path -> !path.equals(directory))
                    .filter(path -> !directory.relativize(path).startsWith(BIN_FOLDER))
                    .sorted(Comparator.reverseOrder()).toList();
        }
        for (Path path : paths) {
            Files.delete(path);
        }
    }

    private void mount(String token, String path, String type, boolean kvVersion2) throws OpenBaoException {
        JsonObject body = new JsonObject();
        body.addProperty("type", type);
        if (kvVersion2) {
            JsonObject options = new JsonObject();
            options.addProperty("version", "2");
            body.add("options", options);
        }
        Response response = client.send("POST", "sys/mounts/" + path, token, body);
        if (!response.isSuccess() && !isInUse(response)) {
            throw response.failure("enable the " + type + " engine at '" + path + "'");
        }
    }

    private static boolean isInUse(Response response) {
        return response.status() == 400 && String.valueOf(response.json()).contains("already in use");
    }

    private static void expect(Response response, String action) throws OpenBaoException {
        if (!response.isSuccess()) {
            throw response.failure(action);
        }
    }

    // sys/health answers 501 before initialization, 503 while sealed, 429 on a standby node and 200 when active
    private int waitForServer(BooleanSupplier isRunning) throws OpenBaoException {
        Instant deadline = clock.instant().plus(READY_TIMEOUT);
        OpenBaoException last = null;
        while (clock.instant().isBefore(deadline)) {
            if (!isRunning.getAsBoolean()) {
                throw new OpenBaoException(OpenBaoException.NO_RESPONSE,
                        "The embedded OpenBao server stopped during its start");
            }
            try {
                return client.send("GET", "sys/health", null, null).status();
            } catch (OpenBaoException e) {
                last = e;
            }
            pause();
        }
        throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The embedded OpenBao server did not answer within "
                + READY_TIMEOUT.toSeconds() + " seconds" + (last != null ? ": " + last.getMessage() : ""));
    }

    private void waitForActive() throws OpenBaoException {
        Instant deadline = clock.instant().plus(READY_TIMEOUT);
        int status = 0;
        while (clock.instant().isBefore(deadline)) {
            status = client.send("GET", "sys/health", null, null).status();
            if (status == 200) {
                return;
            }
            pause();
        }
        throw new OpenBaoException(status, "The embedded OpenBao server did not become active within "
                + READY_TIMEOUT.toSeconds() + " seconds (HTTP status " + status + ")");
    }

    private static void pause() throws OpenBaoException {
        try {
            Thread.sleep(POLL_INTERVAL.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OpenBaoException("The start of OpenBao was interrupted", e);
        }
    }

    private static String firstKey(@Nullable JsonObject json) throws OpenBaoException {
        if (json != null && json.get("keys_base64") instanceof JsonArray keys && !keys.isEmpty()
                && keys.get(0).isJsonPrimitive()) {
            return keys.get(0).getAsString();
        }
        throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "OpenBao returned no unseal key");
    }

    private void save(EmbeddedKey key, Path stateFile, State state) throws EmbeddedException, IOException {
        byte[] bytes = GSON.toJson(state).getBytes(StandardCharsets.UTF_8);
        try {
            key.writeFile(stateFile, STATE_PURPOSE, bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static State parse(byte[] bytes) throws EmbeddedException {
        try {
            State state = GSON.fromJson(new String(bytes, StandardCharsets.UTF_8), State.class);
            if (state == null) {
                throw new EmbeddedException("The file " + STATE_FILE + " is empty");
            }
            return state;
        } catch (JsonParseException e) {
            throw new EmbeddedException("The file " + STATE_FILE + " is damaged", e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static String required(@Nullable String value, String what) throws EmbeddedException {
        if (value == null || value.isEmpty()) {
            throw new EmbeddedException("The file " + STATE_FILE + " has no " + what);
        }
        return value;
    }

    /**
     * Throws if the platform secure storage cannot give the key. Wraps {@link PlatformKeyException}.
     */
    /**
     * Checks that the key opens the state of an earlier start, before the add-on downloads or writes anything.
     *
     * @param directory the folder of the embedded server
     * @param key the key of embedded mode
     * @throws EmbeddedException if the key belongs to other hardware
     */
    static void checkKey(Path directory, EmbeddedKey key) throws EmbeddedException, IOException {
        readState(directory, key);
    }

    private static Optional<byte[]> readState(Path directory, EmbeddedKey key) throws EmbeddedException, IOException {
        try {
            return key.readFile(directory.resolve(STATE_FILE), STATE_PURPOSE);
        } catch (WrongKeyException e) {
            throw new EmbeddedException("The key of embedded mode cannot open " + STATE_FILE
                    + ". This happens after a restore on other hardware or a cleared TPM. A restore with the "
                    + "recovery key is not available yet: delete the folder " + directory
                    + " to start with an empty OpenBao, and enter the secrets again.", e);
        }
    }

    static EmbeddedKey loadKey(PlatformSecureStorage storage) throws EmbeddedException {
        try {
            return EmbeddedKey.load(storage);
        } catch (PlatformKeyException e) {
            throw new EmbeddedException("Cannot load the key of embedded mode: " + e.getMessage(), e);
        }
    }
}
