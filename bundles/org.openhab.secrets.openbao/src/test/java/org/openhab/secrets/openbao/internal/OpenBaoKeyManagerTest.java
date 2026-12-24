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
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyState;

/**
 * Tests {@link OpenBaoKeyManager}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoKeyManagerTest {

    private final OpenBaoProvider provider = mock(OpenBaoProvider.class);
    private final OpenBaoKeyManager manager = new OpenBaoKeyManager(provider);

    private static void assertReason(Reason reason, Executable action) {
        assertEquals(reason, assertThrows(EncryptionKeyException.class, action).getReason());
    }

    @Test
    void reportsTheStateOfTheProvider() {
        EncryptionKeyState state = new EncryptionKeyState("b5cf0504", false, false, null, null, false, false, "cng",
                null);
        when(provider.getId()).thenReturn("openbao");
        when(provider.getKeyState()).thenReturn(state);
        assertEquals("openbao", manager.getProviderId());
        assertEquals(state, manager.getKeyState());
    }

    @Test
    void givesTheRecoveryKeyOnlyOnce() throws Exception {
        when(provider.takeRecoveryKey()).thenReturn(Optional.of("cmVjb3Zlcnk=")).thenReturn(Optional.empty());
        assertEquals("cmVjb3Zlcnk=", new String(manager.takeRecoveryKey()));
        assertReason(Reason.ALREADY_SHOWN, manager::takeRecoveryKey);
    }

    @Test
    void reportsAServerThatDoesNotRunAsUnavailable() throws Exception {
        when(provider.takeRecoveryKey()).thenThrow(new EmbeddedException("not running"))
                .thenThrow(new IOException("disk"));
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
    }

    @Test
    void neverDeletesSecrets() throws Exception {
        assertReason(Reason.READ_ONLY, manager::createKey);
        assertReason(Reason.READ_ONLY, manager::resetKey);
        assertReason(Reason.READ_ONLY, () -> manager.restoreKey("cmVjb3Zlcnk=".toCharArray(), true));
        verify(provider, never()).reset();
    }
}
