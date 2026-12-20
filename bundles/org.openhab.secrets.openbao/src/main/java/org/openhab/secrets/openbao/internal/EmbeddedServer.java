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
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.secrets.openbao.internal.EmbeddedOpenBao.Credentials;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Starts, watches and stops the embedded OpenBao server. Every step runs on the scheduler, never on the thread that
 * activates the add-on. A server that stops is started again after a delay, and so is a start that failed for a
 * reason that can pass, such as a failed download.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class EmbeddedServer {

    static final Duration RETRY_DELAY = Duration.ofSeconds(30);

    /**
     * Learns whether the server can be used.
     */
    interface Listener {
        void ready(OpenBaoStore store);

        void unavailable(String reason);
    }

    /**
     * What embedded mode needs from its surroundings.
     *
     * @param directory the data folder, for example <code>userdata/openbao</code>
     * @param scheduler runs the start, which can take minutes for a download
     * @param downloader downloads an OpenBao release
     * @param platform the platform of the OpenBao releases, see {@link BaoBinary#platform(String, String)}
     * @param pathVariable the value of <code>PATH</code>, or <code>null</code>
     */
    record Environment(Path directory, ScheduledExecutorService scheduler, BaoBinary.Downloader downloader,
            String platform, @Nullable String pathVariable) {
    }

    private final Logger logger = LoggerFactory.getLogger(EmbeddedServer.class);

    private final Environment environment;
    private final PlatformSecureStorage storage;
    private final OpenBaoSettings settings;
    private final String baoPath;
    private final Clock clock;
    private final Listener listener;
    private final BaoProcess process;
    private final EmbeddedOpenBao openBao;

    private @Nullable EmbeddedKey key;
    private @Nullable ScheduledFuture<?> task;
    private int generation;
    private boolean stopped;

    EmbeddedServer(Environment environment, PlatformSecureStorage storage, OpenBaoSettings settings, String baoPath,
            HttpClient httpClient, Clock clock, Listener listener) {
        this.environment = environment;
        this.storage = storage;
        this.settings = settings;
        this.baoPath = baoPath;
        this.clock = clock;
        this.listener = listener;
        int port = settings.serverUri().getPort();
        this.process = new BaoProcess(environment.directory(), port);
        this.openBao = new EmbeddedOpenBao(environment.directory(), settings, httpClient, clock);
    }

    synchronized void start() {
        schedule(Duration.ZERO);
    }

    /**
     * Stops the server. The server is not started again.
     */
    void stop() {
        EmbeddedKey current;
        synchronized (this) {
            stopped = true;
            generation++;
            ScheduledFuture<?> running = task;
            if (running != null) {
                running.cancel(false);
            }
            current = key;
            key = null;
        }
        process.stop();
        if (current != null) {
            current.clear();
        }
    }

    /**
     * Returns the recovery key once, and deletes it.
     *
     * @return the recovery key, or an empty {@link Optional} if it was already shown or the server is not set up
     */
    synchronized Optional<String> takeRecoveryKey() throws EmbeddedException, IOException {
        EmbeddedKey current = key;
        if (current == null) {
            throw new EmbeddedException("The embedded OpenBao server is not running.");
        }
        Optional<String> recovery = openBao.recoveryKey(current);
        if (recovery.isPresent()) {
            openBao.deleteRecoveryKey();
        }
        return recovery;
    }

    private void schedule(Duration delay) {
        if (stopped) {
            return;
        }
        int scheduled = generation;
        task = environment.scheduler().schedule(() -> run(scheduled), delay.toMillis(), TimeUnit.MILLISECONDS);
    }

    private void run(int scheduled) {
        EmbeddedKey current;
        synchronized (this) {
            if (stopped || scheduled != generation) {
                return;
            }
            current = key;
        }
        try {
            if (current == null) {
                current = EmbeddedOpenBao.loadKey(storage);
                synchronized (this) {
                    if (stopped) {
                        current.clear();
                        return;
                    }
                    key = current;
                }
            }
            // a key from other hardware must stop the start before the binary check downloads or writes anything
            EmbeddedOpenBao.checkKey(environment.directory(), current);
            Path program = new BaoBinary(environment.directory().resolve("bin"), environment.downloader(),
                    environment.platform()).resolve(baoPath, environment.pathVariable(), current);
            int started;
            synchronized (this) {
                if (stopped || scheduled != generation) {
                    return;
                }
                started = ++generation;
                process.start(program, exitCode -> exited(started, exitCode));
            }
            Credentials credentials = openBao.open(current);
            OpenBaoClient client = openBao.client();
            OpenBaoStore store = new OpenBaoStore(client,
                    new AppRoleTokens(client, credentials.roleId(), credentials.secretId(), clock),
                    settings.withRoleId(credentials.roleId()));
            synchronized (this) {
                // the server may have stopped during the setup
                if (stopped || started != generation) {
                    return;
                }
                listener.ready(store);
            }
            logger.info("The embedded OpenBao server is ready");
            if (openBao.hasRecoveryKey()) {
                logger.warn("The recovery key of the embedded OpenBao server was not shown yet. Run "
                        + "'openhab:openbao recovery' in the console once, and keep the key offline. Without it, "
                        + "the secrets are lost when this hardware fails.");
            }
        } catch (EmbeddedException e) {
            // a setting or the data folder must change first, so the start is not repeated
            failed(e.getMessage(), false);
        } catch (OpenBaoException | IOException e) {
            failed("The embedded OpenBao server cannot start: " + e.getMessage(), true);
        } catch (RuntimeException e) {
            logger.warn("The embedded OpenBao server cannot start", e);
            failed("The embedded OpenBao server cannot start: " + e.getMessage(), true);
        }
    }

    private void failed(@Nullable String reason, boolean retry) {
        synchronized (this) {
            if (stopped) {
                return;
            }
            generation++;
        }
        process.stop();
        synchronized (this) {
            if (stopped) {
                return;
            }
            listener.unavailable(String.valueOf(reason)
                    + (retry ? " openHAB tries again in " + RETRY_DELAY.toSeconds() + " seconds." : ""));
            if (retry) {
                schedule(RETRY_DELAY);
            }
        }
    }

    private synchronized void exited(int started, int exitCode) {
        if (stopped || started != generation) {
            return;
        }
        generation++;
        listener.unavailable("The embedded OpenBao server stopped with exit code " + exitCode
                + ". openHAB starts it again in " + RETRY_DELAY.toSeconds() + " seconds. The debug log of "
                + BaoProcess.class.getPackageName() + " shows its output.");
        schedule(RETRY_DELAY);
    }
}
