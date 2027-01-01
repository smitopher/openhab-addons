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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.secrets.openbao.internal.OpenBaoClient.Token;

/**
 * Keeps a token from an AppRole login. It logs in when no token exists, when three quarters of the lease have passed,
 * and after OpenBao refused a token.
 * <p>
 * Only one login runs at a time. Other callers wait for it, and no lock is held during the request.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class AppRoleTokens {

    /**
     * How long openHAB does not repeat a login that OpenBao refused. By default, OpenBao locks the role for each client
     * after five refused logins, and counts a refused login for 15 minutes.
     */
    static final Duration REFUSED_WAIT = Duration.ofMinutes(20);
    private static final Duration LOGIN_WAIT = Duration.ofSeconds(30);

    private final OpenBaoClient client;
    private final String roleId;
    private final String secretId;
    private final Clock clock;
    private final Lock newTokenLock = new ReentrantLock();

    private @Nullable Token token;
    private @Nullable Instant refreshAt;
    private @Nullable CompletableFuture<Token> login;
    private @Nullable OpenBaoException refusal;
    private Instant refusedUntil = Instant.MIN;

    AppRoleTokens(OpenBaoClient client, String roleId, String secretId, Clock clock) {
        this.client = client;
        this.roleId = roleId;
        this.secretId = secretId;
        this.clock = clock;
    }

    /**
     * @return a token, after a login if needed
     * @throws OpenBaoException if the login fails
     */
    String token() throws OpenBaoException {
        CompletableFuture<Token> pending;
        boolean owner = false;
        synchronized (this) {
            Token current = token;
            Instant refresh = refreshAt;
            if (current != null && (refresh == null || clock.instant().isBefore(refresh))) {
                return current.value();
            }
            requireNotRefused(clock.instant());
            pending = login;
            if (pending == null) {
                pending = new CompletableFuture<>();
                login = pending;
                owner = true;
            }
        }
        if (owner) {
            login(pending);
        }
        return await(pending).value();
    }

    /**
     * Logs in for a token that only the caller uses and revokes. OpenBao ends a token together with its leases, so the
     * shared token cannot have any.
     *
     * @return the token
     * @throws OpenBaoException if the login fails, or if OpenBao refused the last login a short time ago
     */
    Token newToken() throws OpenBaoException {
        // one login at a time, because several refused logins at once would lock the role
        newTokenLock.lock();
        try {
            Instant start = clock.instant();
            synchronized (this) {
                requireNotRefused(start);
            }
            try {
                return client.login(roleId, secretId);
            } catch (OpenBaoException e) {
                if (e.isLoginRefused()) {
                    synchronized (this) {
                        refusal = e;
                        refusedUntil = start.plus(REFUSED_WAIT);
                    }
                }
                throw e;
            }
        } finally {
            newTokenLock.unlock();
        }
    }

    // the caller holds the lock
    private void requireNotRefused(Instant now) throws OpenBaoException {
        OpenBaoException refused = refusal;
        if (refused != null && now.isBefore(refusedUntil)) {
            throw new OpenBaoException(refused.getStatus(), String.valueOf(refused.getMessage()));
        }
    }

    /**
     * Drops a token that OpenBao refused, so that the next call logs in again.
     *
     * @param refused the token
     */
    synchronized void invalidate(String refused) {
        Token current = token;
        if (current != null && current.value().equals(refused)) {
            token = null;
            refreshAt = null;
        }
    }

    // Completes the pending login in all cases, so that no caller waits for a login that ended with an error
    private void login(CompletableFuture<Token> pending) {
        Instant start = clock.instant();
        Token result = null;
        Exception failure = null;
        try {
            result = client.login(roleId, secretId);
        } catch (OpenBaoException | RuntimeException e) {
            failure = e;
        } finally {
            synchronized (this) {
                if (result != null) {
                    token = result;
                    long lease = result.lease().toMillis();
                    refreshAt = lease > 0 ? start.plusMillis(lease * 3 / 4) : null;
                }
                refusal = failure instanceof OpenBaoException e && e.isLoginRefused() ? e : null;
                refusedUntil = start.plus(REFUSED_WAIT);
                login = null;
            }
            if (result != null) {
                pending.complete(result);
            } else {
                pending.completeExceptionally(
                        failure != null ? failure : new OpenBaoException("The login to OpenBao failed", null));
            }
        }
    }

    private static Token await(CompletableFuture<Token> pending) throws OpenBaoException {
        try {
            return pending.get(LOGIN_WAIT.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OpenBaoException("The login to OpenBao was interrupted", e);
        } catch (TimeoutException e) {
            throw new OpenBaoException("The login to OpenBao did not finish in time", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof OpenBaoException cause) {
                throw cause;
            }
            throw new OpenBaoException("The login to OpenBao failed", e.getCause());
        }
    }
}
