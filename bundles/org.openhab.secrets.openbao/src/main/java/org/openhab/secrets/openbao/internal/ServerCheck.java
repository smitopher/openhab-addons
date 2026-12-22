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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Tests whether openHAB can log in to an external OpenBao server and encrypt a value there, so that the user does not
 * find a wrong setting only when a Thing fails.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class ServerCheck {

    static final Duration RETRY_DELAY = Duration.ofSeconds(10);
    static final String REFUSED_ADVICE = ". openHAB waits " + AppRoleTokens.REFUSED_WAIT.toMinutes()
            + " minutes before it tries again, because OpenBao locks a role after several refused logins. "
            + "A new login or changed settings are tried at once.";
    private static final String CONTEXT = "openhab:check";

    /**
     * @param problem why the server cannot be used, or <code>null</code> if it works
     * @param loginRefused <code>true</code> if the server answered and refused the credentials
     */
    record Result(@Nullable String problem, boolean loginRefused) {
    }

    private final Logger logger = LoggerFactory.getLogger(ServerCheck.class);

    private final OpenBaoStore store;
    private final ExecutorService executor;
    private final Clock clock;

    private @Nullable Result result;
    private Instant nextStart = Instant.MIN;
    private boolean running;

    ServerCheck(OpenBaoStore store, ExecutorService executor, Clock clock) {
        this.store = store;
        this.executor = executor;
        this.clock = clock;
    }

    /**
     * Returns the last result. After a failure, it also starts the next test, but not more often than every
     * {@link #RETRY_DELAY}. So the state recovers while somebody looks at it, and nothing polls the server otherwise.
     *
     * @return the result, or <code>null</code> while the first test runs
     */
    @Nullable
    Result getResult() {
        Result current;
        synchronized (this) {
            current = result;
        }
        if (current != null && current.problem() != null) {
            start();
        }
        return current;
    }

    /**
     * Starts a test, unless one runs or the last one was a moment ago.
     */
    void start() {
        synchronized (this) {
            if (running || clock.instant().isBefore(nextStart)) {
                return;
            }
            running = true;
        }
        try {
            executor.execute(this::run);
        } catch (RejectedExecutionException e) {
            finish(new Result("openHAB cannot test the connection to OpenBao now.", false));
        }
    }

    private void run() {
        Result next = new Result("The test of the connection to OpenBao failed.", false);
        try {
            next = test();
        } catch (RuntimeException e) {
            logger.debug("The test of the connection to OpenBao failed", e);
        } finally {
            finish(next);
        }
    }

    private Result test() {
        try {
            store.login();
        } catch (OpenBaoException e) {
            return e.isLoginRefused() ? new Result(e.getMessage() + REFUSED_ADVICE, true)
                    : new Result(e.getMessage(), false);
        }
        try {
            store.encrypt("check".toCharArray(), CONTEXT);
        } catch (OpenBaoException e) {
            return new Result("The login to OpenBao works, but the encryption does not: " + e.getMessage(), false);
        }
        return new Result(null, false);
    }

    private synchronized void finish(Result next) {
        result = next;
        nextStart = clock.instant().plus(RETRY_DELAY);
        running = false;
    }
}
