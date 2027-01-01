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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretLease;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

/**
 * Reads and writes secrets in the KV version 2 engine, reads logins with a lease, and encrypts and decrypts with the
 * Transit engine.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoStore {

    // OpenBao has no limit, but a deeper tree under the prefix is a mistake rather than a layout
    private static final int MAX_LIST_DEPTH = 16;
    // these change with time, and last_password is the password before the current one
    private static final Set<String> FIXED_LOGIN_METADATA = Set.of("ttl", "last_vault_rotation", "last_password",
            "rotation_period", "rotation_schedule", "rotation_window", "rotation_statements");

    private final Logger logger = LoggerFactory.getLogger(OpenBaoStore.class);

    private final OpenBaoClient client;
    private final AppRoleTokens tokens;
    private final OpenBaoSettings settings;
    private final OpenBaoLeases leases;

    OpenBaoStore(OpenBaoClient client, AppRoleTokens tokens, OpenBaoSettings settings, Clock clock) {
        this.leases = new OpenBaoLeases(client, tokens, clock);
        this.client = client;
        this.tokens = tokens;
        this.settings = settings;
    }

    String roleId() {
        return settings.roleId();
    }

    /**
     * Logs in, unless openHAB has a valid token.
     */
    void login() throws OpenBaoException {
        tokens.token();
    }

    /**
     * Reads a secret with all its fields. An object or a list in a field becomes JSON text.
     *
     * @param name the name. A selected field is ignored.
     * @return the secret, or an empty {@link Optional} if it does not exist
     */
    Optional<Secret> get(SecretName name) throws OpenBaoException {
        Response response = call("GET", dataPath(name), null, OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (response.status() == 404) {
            return Optional.empty();
        }
        if (!response.isSuccess()) {
            throw response.failure("read the secret '" + name.path() + "'");
        }
        return response.data().get("data") instanceof JsonObject fields ? Optional.of(toSecret(fields, null))
                : Optional.empty();
    }

    /**
     * Reads a login with a lease. OpenBao creates a new login for each call, unless the role has a permanent one.
     *
     * @return the login, or an empty {@link Optional} if OpenBao has no such role
     */
    Optional<Secret> get(LeasePath path) throws OpenBaoException {
        if (!path.fixed()) {
            return leases.create(path);
        }
        Response response = call("GET", path.path(), null, OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (OpenBaoLeases.isUnknownRole(response)) {
            return Optional.empty();
        }
        if (!response.isSuccess()) {
            throw response.failure("read the login '" + path.path() + "'");
        }
        JsonObject fields = response.data();
        // the login has no lease in OpenBao, but it stops working when OpenBao changes the password
        SecretLease lease = new SecretLease("", OpenBaoLeases.seconds(fields, "ttl"), false);
        FIXED_LOGIN_METADATA.forEach(fields::remove);
        return Optional.of(toSecret(fields, lease));
    }

    Optional<SecretLease> renew(SecretLease lease) throws OpenBaoException {
        return leases.renew(lease);
    }

    void release(SecretLease lease) {
        leases.release(lease);
    }

    /**
     * Ends all leases.
     */
    void close(ExecutorService executor) {
        leases.close(executor);
    }

    static Secret toSecret(JsonObject fields, @Nullable SecretLease lease) {
        Map<String, char[]> values = new HashMap<>();
        fields.entrySet().forEach(entry -> {
            JsonElement value = entry.getValue();
            if (!value.isJsonNull()) {
                values.put(entry.getKey(),
                        (value.isJsonPrimitive() ? value.getAsString() : value.toString()).toCharArray());
            }
        });
        return new Secret(values, lease);
    }

    /**
     * Lists the secrets under the prefix. Names that are not valid secret names are left out.
     */
    List<SecretInfo> list() throws OpenBaoException {
        List<SecretInfo> result = new ArrayList<>();
        list("", 0, result);
        return result;
    }

    private void list(String folder, int depth, List<SecretInfo> result) throws OpenBaoException {
        String path = folder.isEmpty() ? settings.kvPathPrefix() : settings.kvPath(folder);
        String metadataPath = settings.kvMount() + "/metadata" + (path.isEmpty() ? "/" : "/" + path + "/");
        Response response = call("GET", metadataPath, null, OpenBaoClient.CONTENT_TYPE_JSON, Map.of("list", "true"));
        if (response.status() == 404) {
            return;
        }
        if (!response.isSuccess()) {
            throw response.failure("list the secrets");
        }
        if (!(response.data().get("keys") instanceof JsonArray keys)) {
            return;
        }
        for (JsonElement element : keys) {
            String key = element.isJsonPrimitive() ? element.getAsString() : "";
            boolean isFolder = key.endsWith("/");
            String segment = isFolder ? key.substring(0, key.length() - 1) : key;
            if (!SecretName.isValidSegment(segment)) {
                logger.debug("Leaving out the key '{}' under '{}', because it is not a valid secret name", key, folder);
                continue;
            }
            String relative = folder.isEmpty() ? segment : folder + "/" + segment;
            if (isFolder) {
                if (depth + 1 < MAX_LIST_DEPTH) {
                    list(relative, depth + 1, result);
                }
            } else {
                result.add(new SecretInfo(relative, lastModified(relative)));
            }
        }
    }

    private @Nullable Instant lastModified(String path) throws OpenBaoException {
        Response response = call("GET", settings.kvMount() + "/metadata/" + settings.kvPath(path), null,
                OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (!response.isSuccess()) {
            return null;
        }
        JsonElement updated = response.data().get("updated_time");
        if (updated == null || !updated.isJsonPrimitive()) {
            return null;
        }
        try {
            return Instant.parse(updated.getAsString());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /**
     * Creates a secret, or replaces it with all its fields.
     */
    void put(SecretName name, Secret secret) throws OpenBaoException {
        JsonObject fields = new JsonObject();
        secret.getFieldNames().forEach(field -> secret.get(field).ifPresent(value -> {
            fields.addProperty(field, new String(value));
            Arrays.fill(value, '\0');
        }));
        JsonObject body = new JsonObject();
        body.add("data", fields);
        Response response = call("POST", dataPath(name), body, OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (!response.isSuccess()) {
            throw response.failure("write the secret '" + name.path() + "'");
        }
    }

    /**
     * Sets a field of a secret, and keeps its other fields. Creates the secret if it does not exist.
     */
    void putField(SecretName name, char[] value) throws OpenBaoException {
        JsonObject fields = new JsonObject();
        fields.addProperty(name.fieldOrDefault(), new String(value));
        JsonObject body = new JsonObject();
        body.add("data", fields);
        Response response = call("PATCH", dataPath(name), body, OpenBaoClient.CONTENT_TYPE_MERGE_PATCH, Map.of());
        if (response.status() == 404) {
            response = call("POST", dataPath(name), body, OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        }
        if (!response.isSuccess()) {
            throw response.failure("write the secret '" + name.path() + "'");
        }
    }

    /**
     * Sets the password of a person who logs in to the web UI of the embedded server, and creates the user if needed.
     * The user gets the policy for people, see {@link EmbeddedOpenBao#peoplePolicy(OpenBaoSettings)}.
     */
    void setUserPassword(String user, char[] password) throws OpenBaoException {
        JsonObject body = new JsonObject();
        body.addProperty("password", new String(password));
        JsonArray policies = new JsonArray();
        policies.add(EmbeddedOpenBao.PEOPLE_POLICY);
        body.add("token_policies", policies);
        Response response = call("POST", "auth/userpass/users/" + user, body, OpenBaoClient.CONTENT_TYPE_JSON,
                Map.of());
        if (response.status() == 403) {
            throw new OpenBaoException(response.status(),
                    "openHAB may not create users on this OpenBao server. A server"
                            + " that alpha 3 or older set up has no login for people. 'openhab:openbao reset' sets the server up"
                            + " again, and deletes every secret in it.");
        }
        if (!response.isSuccess()) {
            throw response.failure("set the password of the user '" + user + "'");
        }
    }

    /**
     * Deletes a secret with all its versions, or only a field if the name selects one.
     */
    void remove(SecretName name) throws OpenBaoException {
        Response response;
        String field = name.field();
        if (field == null) {
            response = call("DELETE", settings.kvMount() + "/metadata/" + settings.kvPath(name.path()), null,
                    OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        } else {
            JsonObject fields = new JsonObject();
            fields.add(field, JsonNull.INSTANCE);
            JsonObject body = new JsonObject();
            body.add("data", fields);
            response = call("PATCH", dataPath(name), body, OpenBaoClient.CONTENT_TYPE_MERGE_PATCH, Map.of());
        }
        if (!response.isSuccess() && response.status() != 404) {
            throw response.failure("delete the secret '" + name.path() + "'");
        }
    }

    /**
     * Encrypts a value with the Transit key. The key is derived from the context.
     *
     * @return the ciphertext, for example <code>vault:v1:…</code>
     */
    String encrypt(char[] plaintext, String context) throws OpenBaoException {
        byte[] bytes = toUtf8(plaintext);
        JsonObject body = new JsonObject();
        try {
            body.addProperty("plaintext", Base64.getEncoder().encodeToString(bytes));
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        body.addProperty("context", base64(context));
        Response response = call("POST", settings.transitMount() + "/encrypt/" + settings.transitKey(), body,
                OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (!response.isSuccess()) {
            throw response.failure("encrypt the value");
        }
        String ciphertext = OpenBaoClient.string(response.data(), "ciphertext");
        if (ciphertext.indexOf('}') >= 0) {
            throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The ciphertext from OpenBao contains '}'");
        }
        return ciphertext;
    }

    /**
     * Decrypts a value with the Transit key.
     *
     * @throws DecryptionException if OpenBao refuses the ciphertext, for example because the context differs
     */
    char[] decrypt(String ciphertext, String context) throws OpenBaoException, DecryptionException {
        JsonObject body = new JsonObject();
        body.addProperty("ciphertext", ciphertext);
        body.addProperty("context", base64(context));
        Response response = call("POST", settings.transitMount() + "/decrypt/" + settings.transitKey(), body,
                OpenBaoClient.CONTENT_TYPE_JSON, Map.of());
        if (response.status() == 400) {
            throw new DecryptionException(response.failureMessage("decrypt the value with this context"));
        }
        if (!response.isSuccess()) {
            throw response.failure("decrypt the value");
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(OpenBaoClient.string(response.data(), "plaintext"));
        } catch (IllegalArgumentException e) {
            throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The plaintext from OpenBao is not base64");
        }
        try {
            return fromUtf8(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // Retries once with a new login when OpenBao refuses the token, because the token may have been revoked or may
    // have expired early
    private Response call(String method, String path, @Nullable JsonObject body, String contentType,
            Map<String, String> parameters) throws OpenBaoException {
        String token = tokens.token();
        Response response = client.send(method, path, token, body, contentType, parameters);
        if (response.status() == 403) {
            tokens.invalidate(token);
            response = client.send(method, path, tokens.token(), body, contentType, parameters);
        }
        return response;
    }

    private String dataPath(SecretName name) {
        return settings.kvMount() + "/data/" + settings.kvPath(name.path());
    }

    private static String base64(String text) {
        return Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    static byte[] toUtf8(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }
        return bytes;
    }

    static char[] fromUtf8(byte[] bytes) throws OpenBaoException {
        CharBuffer buffer;
        try {
            buffer = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes));
        } catch (CharacterCodingException e) {
            throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The plaintext from OpenBao is not UTF-8");
        }
        char[] chars = new char[buffer.remaining()];
        buffer.get(chars);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), '\0');
        }
        return chars;
    }
}
