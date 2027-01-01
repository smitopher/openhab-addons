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

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretLease;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Response;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Token;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Creates logins with a lease, and renews and releases them.
 * <p>
 * OpenBao ends a lease together with the token that created it, and {@link AppRoleTokens} replaces its token regularly.
 * So each lease gets a token of its own from another login. The token is renewed with the lease, and a lease never
 * counts as longer than its token. The release of a lease revokes its token, which the <code>default</code> policy of
 * OpenBao permits, so openHAB needs no permission to revoke leases of others.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoLeases {

    private static final long CLOSE_TIMEOUT_SECONDS = 5;

    /**
     * @param tokenEnd the end of the token, or <code>null</code> if it does not expire
     * @param end the end of the lease
     */
    private record Held(String token, @Nullable Instant tokenEnd, Instant end) {
        @Override
        public String toString() {
            return "Held[tokenEnd=" + tokenEnd + ", end=" + end + "]";
        }
    }

    private final Logger logger = LoggerFactory.getLogger(OpenBaoLeases.class);

    private final OpenBaoClient client;
    private final AppRoleTokens tokens;
    private final Clock clock;
    private final Map<String, Held> leases = new ConcurrentHashMap<>();
    private volatile boolean closed;

    OpenBaoLeases(OpenBaoClient client, AppRoleTokens tokens, Clock clock) {
        this.client = client;
        this.tokens = tokens;
        this.clock = clock;
    }

    /**
     * Creates a login.
     *
     * @return the login, or an empty {@link Optional} if OpenBao has no such role
     */
    Optional<Secret> create(LeasePath path) throws OpenBaoException {
        removeEnded();
        // before the requests, so that openHAB never expects a lease to be longer than it is
        Instant start = clock.instant();
        Token token = tokens.newToken();
        boolean kept = false;
        try {
            Response response = client.send("GET", path.path(), token.value(), null);
            if (isUnknownRole(response)) {
                return Optional.empty();
            }
            if (!response.isSuccess()) {
                throw response.failure("create a login with '" + path.path() + "'");
            }
            JsonObject json = response.json();
            String id = json == null ? "" : text(json, "lease_id");
            if (json == null || id.isEmpty()) {
                throw new OpenBaoException(response.status(), "OpenBao returned no lease for '" + path.path() + "'");
            }
            Instant tokenEnd = token.lease().isZero() ? null : start.plus(token.lease());
            SecretLease lease = lease(id, seconds(json, "lease_duration"), isTrue(json, "renewable"), tokenEnd);
            Secret secret = OpenBaoStore.toSecret(response.data(), lease);
            leases.put(id, new Held(token.value(), tokenEnd, clock.instant().plus(lease.duration())));
            if (closed && leases.remove(id) != null) {
                secret.close();
                throw new OpenBaoException(OpenBaoException.NO_RESPONSE, "The OpenBao add-on is stopped");
            }
            kept = true;
            return Optional.of(secret);
        } finally {
            if (!kept) {
                client.revokeSelf(token.value());
            }
        }
    }

    /**
     * The database engine answers with the status 400 and the other engines with 404.
     */
    static boolean isUnknownRole(Response response) {
        return response.status() == 404
                || response.status() == 400 && response.failureMessage("").contains("unknown role");
    }

    private SecretLease lease(String id, Duration duration, boolean renewable, @Nullable Instant tokenEnd) {
        Duration limited = duration;
        if (tokenEnd != null) {
            Duration rest = Duration.between(clock.instant(), tokenEnd);
            if (rest.compareTo(limited) < 0) {
                limited = rest.isNegative() ? Duration.ZERO : rest;
            }
        }
        return new SecretLease(id, limited, renewable);
    }

    /**
     * Renews a lease and its token.
     *
     * @return the renewed lease, or an empty {@link Optional} if OpenBao does not extend it
     */
    Optional<SecretLease> renew(SecretLease lease) throws OpenBaoException {
        Held held = leases.get(lease.id());
        if (held == null) {
            return Optional.empty();
        }
        Instant tokenEnd = held.tokenEnd();
        if (tokenEnd != null) {
            Instant start = clock.instant();
            Optional<Duration> renewed = client.renewSelf(held.token());
            if (renewed.isPresent()) {
                tokenEnd = start.plus(renewed.get());
            }
        }
        JsonObject body = new JsonObject();
        body.addProperty("lease_id", lease.id());
        Response response = client.send("POST", "sys/leases/renew", held.token(), body);
        if (response.status() == 400 || response.status() == 403 || response.status() == 404) {
            logger.debug("{}", response.failureMessage("renew a lease"));
            return Optional.empty();
        }
        JsonObject json = response.json();
        if (!response.isSuccess() || json == null) {
            throw response.failure("renew a lease");
        }
        SecretLease result = lease(lease.id(), seconds(json, "lease_duration"), isTrue(json, "renewable"), tokenEnd);
        Held next = new Held(held.token(), tokenEnd, clock.instant().plus(result.duration()));
        // not if it was released in the meantime
        return leases.replace(lease.id(), held, next) ? Optional.of(result) : Optional.empty();
    }

    /**
     * Ends a lease with its token.
     */
    void release(SecretLease lease) {
        Held held = leases.remove(lease.id());
        if (held != null) {
            client.revokeSelf(held.token());
        }
    }

    /**
     * Revokes the tokens of leases that ended, because a token can live longer than its lease.
     */
    private void removeEnded() {
        Instant now = clock.instant();
        leases.forEach((id, held) -> {
            if (!now.isBefore(held.end()) && leases.remove(id, held)) {
                client.revokeSelf(held.token());
            }
        });
    }

    /**
     * Ends all leases. This waits a few seconds at most. What is left ends by itself.
     */
    void close(ExecutorService executor) {
        closed = true;
        List<Future<?>> tasks = new ArrayList<>();
        try {
            leases.forEach((id, held) -> {
                if (leases.remove(id, held)) {
                    tasks.add(executor.submit(() -> client.revokeSelf(held.token())));
                }
            });
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(CLOSE_TIMEOUT_SECONDS);
            for (Future<?> task : tasks) {
                task.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (TimeoutException | ExecutionException | RejectedExecutionException e) {
            logger.debug("Not all leases were released, so they end by themselves: {}", e.getClass().getSimpleName());
        }
    }

    private static String text(JsonObject json, String name) {
        JsonElement value = json.get(name);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : "";
    }

    private static boolean isTrue(JsonObject json, String name) {
        return "true".equals(text(json, name));
    }

    /**
     * @throws OpenBaoException if the field is not a number of seconds
     */
    static Duration seconds(JsonObject json, String name) throws OpenBaoException {
        try {
            return Duration.ofSeconds(Math.max(0, Long.parseLong(text(json, name))));
        } catch (NumberFormatException e) {
            throw new OpenBaoException(OpenBaoException.NO_RESPONSE,
                    "The response of OpenBao has no valid '" + name + "'");
        }
    }
}
