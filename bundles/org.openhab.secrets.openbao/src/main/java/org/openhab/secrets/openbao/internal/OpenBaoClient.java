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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.client.StringRequestContent;
import org.eclipse.jetty.http.HttpHeader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

/**
 * Sends requests to the HTTP API that OpenBao shares with HashiCorp Vault.
 * <p>
 * Tokens and secret values are Java strings here, because the JSON bodies and the request headers need strings.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoClient {

    static final String CONTENT_TYPE_JSON = "application/json";
    static final String CONTENT_TYPE_MERGE_PATCH = "application/merge-patch+json";

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final int MAX_ERROR_LENGTH = 200;

    // serializeNulls, because a JSON merge patch removes a field with null
    private static final Gson GSON = new GsonBuilder().serializeNulls().create();

    private final Logger logger = LoggerFactory.getLogger(OpenBaoClient.class);

    private final HttpClient httpClient;
    private final String apiBase;
    private final @Nullable String namespace;

    /**
     * @param httpClient a started HTTP client
     * @param serverUri the address of the server, without a path
     * @param namespace the namespace, or <code>null</code> for the root namespace
     */
    OpenBaoClient(HttpClient httpClient, URI serverUri, @Nullable String namespace) {
        this.httpClient = httpClient;
        this.apiBase = serverUri + "/v1/";
        this.namespace = namespace;
    }

    /**
     * The response to a request.
     *
     * @param status the HTTP status
     * @param json the body, or <code>null</code> if it is empty or not a JSON object
     */
    record Response(int status, @Nullable JsonObject json) {

        boolean isSuccess() {
            return status >= 200 && status < 300;
        }

        /**
         * @return the <code>data</code> object of the body
         * @throws OpenBaoException if the body has no <code>data</code> object
         */
        JsonObject data() throws OpenBaoException {
            return object(json, "data");
        }

        /**
         * @param action what the request did, for example "read the secret"
         * @return an exception that describes the failure. It contains the errors that OpenBao returned, which name
         *         no secret values.
         */
        OpenBaoException failure(String action) {
            return new OpenBaoException(status, failureMessage(action));
        }

        /**
         * @param action what the request did
         * @return the message of {@link #failure(String)}
         */
        String failureMessage(String action) {
            String reason = switch (status) {
                case 403 -> "permission denied";
                case 503 -> "OpenBao is sealed or not ready";
                default -> "HTTP status " + status;
            };
            JsonObject body = json;
            if (body != null && body.get("errors") instanceof JsonArray errors && !errors.isEmpty()) {
                StringBuilder text = new StringBuilder();
                for (JsonElement error : errors) {
                    if (!text.isEmpty()) {
                        text.append("; ");
                    }
                    text.append(error.isJsonPrimitive() ? error.getAsString() : error.toString());
                }
                String errorText = text.length() > MAX_ERROR_LENGTH ? text.substring(0, MAX_ERROR_LENGTH) + "…"
                        : text.toString();
                reason += ": " + errorText.replace('\n', ' ');
            }
            return "Cannot " + action + " (" + reason + ")";
        }
    }

    /**
     * Sends a request.
     *
     * @param method the HTTP method
     * @param path the path under <code>/v1/</code>. Its segments must be valid ({@link SecretName#isValidPath}).
     * @param token the token, or <code>null</code> for a request without one
     * @param body the JSON body, or <code>null</code> for a request without a body
     * @param contentType the content type of the body
     * @param parameters the query parameters
     * @return the response
     * @throws OpenBaoException if no response arrives
     */
    Response send(String method, String path, @Nullable String token, @Nullable JsonObject body, String contentType,
            Map<String, String> parameters) throws OpenBaoException {
        return send(method, path, token, body, contentType, parameters, TIMEOUT);
    }

    /**
     * Sends a request with a longer wait for the answer than {@link #TIMEOUT}.
     */
    Response send(String method, String path, @Nullable String token, @Nullable JsonObject body, Duration timeout)
            throws OpenBaoException {
        return send(method, path, token, body, CONTENT_TYPE_JSON, Map.of(), timeout);
    }

    private Response send(String method, String path, @Nullable String token, @Nullable JsonObject body,
            String contentType, Map<String, String> parameters, Duration timeout) throws OpenBaoException {
        // no redirects: Jetty would send the token to the new location, which may be another host
        Request request = httpClient.newRequest(apiBase + path).method(method).followRedirects(false)
                .timeout(timeout.toMillis(), TimeUnit.MILLISECONDS);
        request.headers(headers -> {
            headers.put(HttpHeader.ACCEPT, CONTENT_TYPE_JSON);
            if (token != null) {
                headers.put("X-Vault-Token", token);
            }
            String ns = namespace;
            if (ns != null) {
                headers.put("X-Vault-Namespace", ns);
            }
        });
        parameters.forEach(request::param);
        if (body != null) {
            request.body(new StringRequestContent(contentType, GSON.toJson(body), StandardCharsets.UTF_8));
        }
        ContentResponse response;
        try {
            response = request.send();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OpenBaoException("The request to OpenBao was interrupted", e);
        } catch (TimeoutException e) {
            throw new OpenBaoException("OpenBao did not answer within " + timeout.toSeconds() + " seconds", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            throw new OpenBaoException("Cannot reach OpenBao: " + (cause != null ? cause.getMessage() : e.getMessage()),
                    cause);
        }
        return new Response(response.getStatus(), parse(response.getContentAsString()));
    }

    /**
     * Sends a request with a JSON body and no query parameters.
     */
    Response send(String method, String path, @Nullable String token, @Nullable JsonObject body)
            throws OpenBaoException {
        return send(method, path, token, body, CONTENT_TYPE_JSON, Map.of());
    }

    /**
     * Logs in with an AppRole.
     *
     * @param roleId the role_id
     * @param secretId the secret_id
     * @return the token
     * @throws OpenBaoException if the login fails
     */
    Token login(String roleId, String secretId) throws OpenBaoException {
        JsonObject body = new JsonObject();
        body.addProperty("role_id", roleId);
        body.addProperty("secret_id", secretId);
        Response response = send("POST", "auth/approle/login", null, body);
        if (!response.isSuccess()) {
            throw response.failure("log in with the AppRole");
        }
        JsonObject auth = object(response.json(), "auth");
        String token = string(auth, "client_token");
        JsonElement lease = auth.get("lease_duration");
        long leaseSeconds = lease != null && lease.isJsonPrimitive() ? lease.getAsLong() : 0;
        return new Token(token, Duration.ofSeconds(Math.max(0, leaseSeconds)));
    }

    /**
     * Unwraps a response-wrapped AppRole secret_id.
     *
     * @param wrappingToken the single-use wrapping token
     * @return the secret_id
     * @throws OpenBaoException if the token is not valid, or does not wrap a secret_id
     */
    String unwrapSecretId(String wrappingToken) throws OpenBaoException {
        Response response = send("POST", "sys/wrapping/unwrap", wrappingToken, null);
        if (!response.isSuccess()) {
            throw response.failure("unwrap the wrapping token, which may be expired or already used");
        }
        return string(response.data(), "secret_id");
    }

    /**
     * Extends the life of a token.
     *
     * @param token the token
     * @return the new remaining time, or an empty {@link Optional} if OpenBao does not extend this token
     * @throws OpenBaoException if OpenBao is not available
     */
    Optional<Duration> renewSelf(String token) throws OpenBaoException {
        Response response = send("POST", "auth/token/renew-self", token, null);
        if (response.status() == 400 || response.status() == 403) {
            logger.debug("{}", response.failureMessage("renew the token"));
            return Optional.empty();
        }
        if (!response.isSuccess()) {
            throw response.failure("renew the token");
        }
        return Optional.of(OpenBaoLeases.seconds(object(response.json(), "auth"), "lease_duration"));
    }

    /**
     * Revokes a token that is no longer needed. A failure is only logged, because the token expires anyway.
     *
     * @param token the token
     */
    void revokeSelf(String token) {
        try {
            Response response = send("POST", "auth/token/revoke-self", token, null);
            if (!response.isSuccess()) {
                logger.debug("{}", response.failureMessage("revoke the token"));
            }
        } catch (OpenBaoException e) {
            logger.debug("Cannot revoke the token: {}", e.getMessage());
        }
    }

    /**
     * A token and the time for which it is valid.
     *
     * @param value the token
     * @param lease the lease, or {@link Duration#ZERO} for a token that does not expire
     */
    record Token(String value, Duration lease) {
        @Override
        public String toString() {
            return "Token[lease=" + lease + "]";
        }
    }

    static JsonObject object(@Nullable JsonObject parent, String name) throws OpenBaoException {
        if (parent != null && parent.get(name) instanceof JsonObject child) {
            return child;
        }
        throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The response of OpenBao has no '" + name + "'");
    }

    static String string(JsonObject parent, String name) throws OpenBaoException {
        JsonElement element = parent.get(name);
        if (element != null && element.isJsonPrimitive()) {
            String value = element.getAsString();
            if (!value.isEmpty()) {
                return value;
            }
        }
        throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The response of OpenBao has no '" + name + "'");
    }

    private static @Nullable JsonObject parse(@Nullable String content) {
        if (content == null || content.isBlank()) {
            return null;
        }
        try {
            return JsonParser.parseString(content) instanceof JsonObject object ? object : null;
        } catch (JsonParseException e) {
            return null;
        }
    }
}
