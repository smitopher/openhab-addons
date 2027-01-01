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
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * A small stand-in for the OpenBao API: AppRole login, response unwrapping, KV version 2 under <code>secret/</code>
 * and Transit under <code>transit/</code> with a derived key. The role <code>database/creds/iot</code> creates logins
 * with a lease, and <code>database/static-creds/fixed</code> has one permanent login.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class FakeOpenBao implements AutoCloseable {

    static final String ROLE_ID = "role-1";
    static final String SECRET_ID = "secret-1";

    private final HttpServer server;
    private final Set<String> secretIds = ConcurrentHashMap.newKeySet();
    private final Set<String> tokens = ConcurrentHashMap.newKeySet();
    private final Map<String, String> wrapped = new ConcurrentHashMap<>();
    private final Map<String, Map<String, JsonElement>> kv = new ConcurrentHashMap<>();
    private final Set<String> forbidden = ConcurrentHashMap.newKeySet();
    private final List<String> namespaces = new ArrayList<>();
    private final AtomicInteger logins = new AtomicInteger();
    private final AtomicInteger loginArrivals = new AtomicInteger();
    private final AtomicInteger requests = new AtomicInteger();
    private final AtomicInteger revoked = new AtomicInteger();
    private final AtomicInteger tokenCounter = new AtomicInteger();

    /** The open leases, with the token that each of them ends with */
    final Map<String, String> leases = new ConcurrentHashMap<>();
    private final AtomicInteger leaseCounter = new AtomicInteger();
    volatile long databaseLeaseSeconds = 600;
    volatile long renewedTokenSeconds = 3600;
    volatile JsonObject fixedLogin = new JsonObject();

    volatile boolean sealed;
    volatile long leaseSeconds = 3600;
    volatile @Nullable String ciphertextOverride;
    volatile @Nullable CountDownLatch loginGate;
    volatile @Nullable URI redirectTo;

    FakeOpenBao() throws IOException {
        secretIds.add(SECRET_ID);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/v1/", this::handle);
        server.start();
    }

    URI uri() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @Override
    public void close() {
        server.stop(0);
    }

    int logins() {
        return logins.get();
    }

    /** @return the number of login requests that arrived, including those that wait at {@link #loginGate} */
    int loginArrivals() {
        return loginArrivals.get();
    }

    synchronized List<String> namespaces() {
        return List.copyOf(namespaces);
    }

    int revoked() {
        return revoked.get();
    }

    int requests() {
        return requests.get();
    }

    /** Revokes all tokens, as a restart of a server with in-memory tokens would. */
    void revokeTokens() {
        tokens.clear();
    }

    /** Refuses access to a path, as a policy without that path would. */
    void forbid(String path) {
        forbidden.add(path);
    }

    /** Creates a wrapping token for a secret_id. */
    String wrap(String secretId) {
        secretIds.add(secretId);
        String token = "wrap-" + tokenCounter.incrementAndGet();
        wrapped.put(token, secretId);
        return token;
    }

    /** Creates a wrapping token for a secret_id that does not belong to the role. */
    String wrapForeign(String secretId) {
        String token = "wrap-" + tokenCounter.incrementAndGet();
        wrapped.put(token, secretId);
        return token;
    }

    void putSecret(String path, Map<String, String> fields) {
        Map<String, JsonElement> values = new HashMap<>();
        fields.forEach((name, value) -> values.put(name, new JsonPrimitive(value)));
        kv.put(path, values);
    }

    void putRawSecret(String path, Map<String, JsonElement> fields) {
        kv.put(path, new HashMap<>(fields));
    }

    @Nullable
    Map<String, JsonElement> secret(String path) {
        return kv.get(path);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            requests.incrementAndGet();
            URI redirect = redirectTo;
            if (redirect != null) {
                exchange.getResponseHeaders().set("Location", redirect + exchange.getRequestURI().getPath());
                respond(exchange, 307, null);
                return;
            }
            String namespace = exchange.getRequestHeaders().getFirst("X-Vault-Namespace");
            if (namespace != null) {
                synchronized (this) {
                    namespaces.add(namespace);
                }
            }
            if (sealed) {
                respond(exchange, 503, error("Vault is sealed"));
                return;
            }
            String path = exchange.getRequestURI().getPath().substring("/v1/".length());
            String method = exchange.getRequestMethod();
            JsonObject body = readBody(exchange);
            if ("auth/approle/login".equals(path)) {
                login(exchange, body);
                return;
            }
            String token = exchange.getRequestHeaders().getFirst("X-Vault-Token");
            if ("sys/wrapping/unwrap".equals(path)) {
                String secretId = token == null ? null : wrapped.remove(token);
                if (secretId == null) {
                    respond(exchange, 400, error("wrapping token is not valid or does not exist"));
                } else {
                    JsonObject data = new JsonObject();
                    data.addProperty("secret_id", secretId);
                    data.addProperty("secret_id_accessor", "accessor");
                    respond(exchange, 200, withData(data));
                }
                return;
            }
            if (token == null || !tokens.contains(token) || forbidden.contains(path)) {
                respond(exchange, 403, error("permission denied"));
                return;
            }
            if ("auth/token/revoke-self".equals(path) && "POST".equals(method)) {
                tokens.remove(token);
                leases.values().removeIf(token::equals);
                revoked.incrementAndGet();
                respond(exchange, 204, null);
            } else if ("auth/token/renew-self".equals(path) && "POST".equals(method)) {
                JsonObject auth = new JsonObject();
                auth.addProperty("client_token", token);
                auth.addProperty("lease_duration", renewedTokenSeconds);
                JsonObject response = new JsonObject();
                response.add("auth", auth);
                respond(exchange, 200, response);
            } else if ("sys/leases/renew".equals(path) && "POST".equals(method)) {
                String id = body == null ? null : text(body, "lease_id");
                if (id == null || !leases.containsKey(id)) {
                    respond(exchange, 400, error("lease not found"));
                } else {
                    respond(exchange, 200, lease(id));
                }
            } else if ("database/creds/iot".equals(path) && "GET".equals(method)) {
                int number = leaseCounter.incrementAndGet();
                String id = "database/creds/iot/" + number;
                leases.put(id, token);
                JsonObject response = lease(id);
                JsonObject data = new JsonObject();
                data.addProperty("username", "v-iot-" + number);
                data.addProperty("password", "pw-" + number);
                response.add("data", data);
                respond(exchange, 200, response);
            } else if ("database/creds/nolease".equals(path)) {
                respond(exchange, 200, withData(new JsonObject()));
            } else if (path.startsWith("database/creds/")) {
                respond(exchange, 400, error("unknown role: " + path.substring("database/creds/".length())));
            } else if ("database/static-creds/fixed".equals(path) && "GET".equals(method)) {
                respond(exchange, 200, withData(fixedLogin));
            } else if (path.startsWith("secret/data/")) {
                kvData(exchange, method, path.substring("secret/data/".length()), body);
            } else if (path.startsWith("secret/metadata/")) {
                kvMetadata(exchange, method, path.substring("secret/metadata/".length()));
            } else if ("transit/encrypt/openhab".equals(path) && "POST".equals(method)) {
                encrypt(exchange, body);
            } else if ("transit/decrypt/openhab".equals(path) && "POST".equals(method)) {
                decrypt(exchange, body);
            } else {
                respond(exchange, 404, error("no handler for route"));
            }
        }
    }

    private JsonObject lease(String id) {
        JsonObject response = new JsonObject();
        response.addProperty("lease_id", id);
        response.addProperty("lease_duration", databaseLeaseSeconds);
        response.addProperty("renewable", true);
        return response;
    }

    private void login(HttpExchange exchange, @Nullable JsonObject body) throws IOException {
        loginArrivals.incrementAndGet();
        CountDownLatch gate = loginGate;
        if (gate != null) {
            try {
                gate.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        logins.incrementAndGet();
        if (body == null || !ROLE_ID.equals(text(body, "role_id"))
                || !secretIds.contains(String.valueOf(text(body, "secret_id")))) {
            respond(exchange, 400, error("invalid role or secret ID"));
            return;
        }
        String token = "token-" + tokenCounter.incrementAndGet();
        tokens.add(token);
        JsonObject auth = new JsonObject();
        auth.addProperty("client_token", token);
        auth.addProperty("lease_duration", leaseSeconds);
        auth.addProperty("renewable", true);
        JsonObject response = new JsonObject();
        response.add("auth", auth);
        respond(exchange, 200, response);
    }

    private void kvData(HttpExchange exchange, String method, String path, @Nullable JsonObject body)
            throws IOException {
        switch (method) {
            case "GET" -> {
                Map<String, JsonElement> fields = kv.get(path);
                if (fields == null) {
                    respond(exchange, 404, error(""));
                    return;
                }
                JsonObject data = new JsonObject();
                JsonObject values = new JsonObject();
                fields.forEach(values::add);
                data.add("data", values);
                data.add("metadata", new JsonObject());
                respond(exchange, 200, withData(data));
            }
            case "POST" -> {
                kv.put(path, fields(body));
                respond(exchange, 200, withData(new JsonObject()));
            }
            case "PATCH" -> {
                if (!"application/merge-patch+json".equals(exchange.getRequestHeaders().getFirst("Content-Type"))) {
                    respond(exchange, 415, error("unsupported content type"));
                    return;
                }
                Map<String, JsonElement> fields = kv.get(path);
                if (fields == null) {
                    respond(exchange, 404, error(""));
                    return;
                }
                Map<String, JsonElement> updated = new HashMap<>(fields);
                fields(body).forEach((name, value) -> {
                    if (value.isJsonNull()) {
                        updated.remove(name);
                    } else {
                        updated.put(name, value);
                    }
                });
                kv.put(path, updated);
                respond(exchange, 200, withData(new JsonObject()));
            }
            default -> respond(exchange, 405, error("method not allowed"));
        }
    }

    private void kvMetadata(HttpExchange exchange, String method, String path) throws IOException {
        String query = exchange.getRequestURI().getQuery();
        if ("GET".equals(method) && "list=true".equals(query)) {
            Set<String> keys = new TreeSet<>();
            for (String secret : kv.keySet()) {
                if (secret.startsWith(path)) {
                    String rest = secret.substring(path.length());
                    int slash = rest.indexOf('/');
                    keys.add(slash < 0 ? rest : rest.substring(0, slash + 1));
                }
            }
            if (keys.isEmpty()) {
                respond(exchange, 404, error(""));
                return;
            }
            JsonArray array = new JsonArray();
            keys.forEach(array::add);
            JsonObject data = new JsonObject();
            data.add("keys", array);
            respond(exchange, 200, withData(data));
        } else if ("GET".equals(method)) {
            if (!kv.containsKey(path)) {
                respond(exchange, 404, error(""));
                return;
            }
            JsonObject data = new JsonObject();
            data.addProperty("updated_time", Instant.parse("2026-12-01T10:15:30.123456789Z").toString());
            respond(exchange, 200, withData(data));
        } else if ("DELETE".equals(method)) {
            kv.remove(path);
            respond(exchange, 204, null);
        } else {
            respond(exchange, 405, error("method not allowed"));
        }
    }

    // The ciphertext carries the context, so that a decryption with another context fails like a derived key
    private void encrypt(HttpExchange exchange, @Nullable JsonObject body) throws IOException {
        String context = body == null ? null : text(body, "context");
        String plaintext = body == null ? null : text(body, "plaintext");
        if (context == null || plaintext == null) {
            respond(exchange, 400, error("missing 'context' for key derivation"));
            return;
        }
        String override = ciphertextOverride;
        JsonObject data = new JsonObject();
        data.addProperty("ciphertext",
                override != null ? override
                        : "vault:v1:" + Base64.getEncoder()
                                .encodeToString((context + ":" + plaintext).getBytes(StandardCharsets.UTF_8)));
        respond(exchange, 200, withData(data));
    }

    private void decrypt(HttpExchange exchange, @Nullable JsonObject body) throws IOException {
        String context = body == null ? null : text(body, "context");
        String ciphertext = body == null ? null : text(body, "ciphertext");
        if (context == null || ciphertext == null || !ciphertext.startsWith("vault:v1:")) {
            respond(exchange, 400, error("invalid ciphertext"));
            return;
        }
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(ciphertext.substring("vault:v1:".length())),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            respond(exchange, 400, error("invalid ciphertext"));
            return;
        }
        if (!decoded.startsWith(context + ":")) {
            respond(exchange, 400, error("cipher: message authentication failed"));
            return;
        }
        JsonObject data = new JsonObject();
        data.addProperty("plaintext", decoded.substring(context.length() + 1));
        respond(exchange, 200, withData(data));
    }

    private static Map<String, JsonElement> fields(@Nullable JsonObject body) {
        Map<String, JsonElement> fields = new HashMap<>();
        if (body != null && body.get("data") instanceof JsonObject data) {
            data.entrySet().forEach(entry -> fields.put(entry.getKey(), entry.getValue()));
        }
        return fields;
    }

    private static @Nullable String text(JsonObject body, String name) {
        JsonElement element = body.get(name);
        return element != null && element.isJsonPrimitive() ? element.getAsString() : null;
    }

    private static @Nullable JsonObject readBody(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return text.isBlank() ? null : JsonParser.parseString(text).getAsJsonObject();
        }
    }

    private static JsonObject withData(JsonObject data) {
        JsonObject response = new JsonObject();
        response.add("data", data);
        return response;
    }

    private static JsonObject error(String message) {
        JsonArray errors = new JsonArray();
        if (!message.isEmpty()) {
            errors.add(message);
        }
        JsonObject response = new JsonObject();
        response.add("errors", errors);
        return response;
    }

    private static void respond(HttpExchange exchange, int status, @Nullable JsonObject body) throws IOException {
        if (body == null) {
            exchange.sendResponseHeaders(status, -1);
            return;
        }
        byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
