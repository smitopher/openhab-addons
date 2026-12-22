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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ExecutorService;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * Tests for {@link ServerCheck}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ServerCheckTest {

    private static final Instant START = Instant.parse("2026-12-22T12:00:00Z");

    private @Mock @NonNullByDefault({}) OpenBaoStore store;
    private @Mock @NonNullByDefault({}) ExecutorService executor;
    private @Mock @NonNullByDefault({}) Clock clock;
    private final Deque<Runnable> tasks = new ArrayDeque<>();
    private @NonNullByDefault({}) ServerCheck check;

    @BeforeEach
    void setUp() {
        doAnswer(invocation -> tasks.add(invocation.getArgument(0))).when(executor).execute(any());
        when(clock.instant()).thenReturn(START);
        check = new ServerCheck(store, executor, clock);
    }

    @Test
    void hasNoResultUntilTheTestIsDone() throws Exception {
        check.start();
        check.start();
        assertNull(check.getResult());
        assertEquals(1, tasks.size());
        tasks.remove().run();
        assertEquals(new ServerCheck.Result(null, false), check.getResult());
        when(clock.instant()).thenReturn(START.plusSeconds(3600));
        check.getResult();
        assertTrue(tasks.isEmpty(), "a server that works is not tested again");
    }

    @Test
    void testsAgainAfterAFailureButNotAtOnce() throws Exception {
        doThrow(new OpenBaoException(503, "sealed")).doNothing().when(store).login();
        check.start();
        tasks.remove().run();
        assertEquals(new ServerCheck.Result("sealed", false), check.getResult());
        assertTrue(tasks.isEmpty());
        when(clock.instant()).thenReturn(START.plus(ServerCheck.RETRY_DELAY));
        assertEquals("sealed", check.getResult().problem(), "the old result stays until the new one is there");
        tasks.remove().run();
        assertNull(check.getResult().problem());
    }

    @Test
    void tellsARefusedLoginFromARefusedEncryption() throws Exception {
        doThrow(new OpenBaoException(400, "invalid secret id")).when(store).login();
        check.start();
        tasks.remove().run();
        assertTrue(check.getResult().loginRefused());

        doNothing().when(store).login();
        when(store.encrypt(any(), anyString())).thenThrow(new OpenBaoException(403, "permission denied"));
        when(clock.instant()).thenReturn(START.plus(ServerCheck.RETRY_DELAY));
        check.getResult();
        tasks.remove().run();
        assertFalse(check.getResult().loginRefused());
        assertTrue(String.valueOf(check.getResult().problem()).contains("permission denied"));
    }
}
