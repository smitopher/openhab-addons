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
package org.openhab.secrets.local.internal;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyState;
import org.osgi.service.component.ComponentContext;

/**
 * Tests {@link LocalKeyManager}. {@link LocalConsoleCommandTest} covers the same actions from the console.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalKeyManagerTest {

    private @TempDir @NonNullByDefault({}) Path folder;
    private final MemoryStorage storage = new MemoryStorage();
    private final ComponentContext componentContext = mock(ComponentContext.class);
    private @NonNullByDefault({}) LocalKeyStore store;
    private @NonNullByDefault({}) LocalKeyManager manager;

    @BeforeEach
    void setUp() {
        store = new LocalKeyStore(storage, folder);
        manager = new LocalKeyManager(store, componentContext);
    }

    private static void assertReason(Reason reason, Executable action) {
        assertEquals(reason, assertThrows(EncryptionKeyException.class, action).getReason());
    }

    @Test
    void reportsTheStateWithoutCreatingAKey() throws Exception {
        assertEquals(new EncryptionKeyState(null, false, true, null, null, false), manager.getKeyState());
        assertEquals(0, storage.stores);

        LocalKey key = store.loadOrCreate();
        assertEquals(new EncryptionKeyState(key.id(), false, true, null, null, false), manager.getKeyState());
        manager.takeRecoveryKey();
        assertEquals(new EncryptionKeyState(key.id(), true, true, null, null, false), manager.getKeyState());
    }

    @Test
    void reportsAKeyThatCannotBeOpenedAsAProblem() {
        storage.broken = true;
        assertEquals(new EncryptionKeyState(null, false, true, "the TPM does not open it", null, false),
                manager.getKeyState());
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
    }

    @Test
    void givesTheRecoveryKeyOnlyOnce() throws Exception {
        assertReason(Reason.NO_KEY, manager::takeRecoveryKey);
        LocalKey key = store.loadOrCreate();
        assertEquals(key.toRecoveryKey(), new String(manager.takeRecoveryKey()));
        assertReason(Reason.ALREADY_SHOWN, manager::takeRecoveryKey);
    }

    @Test
    void doesNotGiveTheRecoveryKeyIfItCannotRecordIt() throws Exception {
        store.loadOrCreate();
        Path file = Files.writeString(folder.resolve("file"), "");
        manager = new LocalKeyManager(new LocalKeyStore(storage, file.resolve("folder")), componentContext);
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
    }

    @Test
    void replacesAKeyOnlyWhenAsked() throws Exception {
        LocalKey old = store.loadOrCreate();
        LocalKey key = LocalKey.random();
        char[] recoveryKey = key.toRecoveryKey().toCharArray();

        assertReason(Reason.OTHER_KEY_EXISTS, () -> manager.restoreKey(recoveryKey, false));
        assertEquals(old.id(), manager.getKeyState().keyId());
        verifyNoInteractions(componentContext);

        manager.restoreKey(recoveryKey, true);
        assertEquals(new EncryptionKeyState(key.id(), true, true, null, null, false), manager.getKeyState());
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void refusesAWrongRecoveryKeyWithoutRepeatingIt() {
        EncryptionKeyException e = assertThrows(EncryptionKeyException.class,
                () -> manager.restoreKey("correct-horse".toCharArray(), true));
        assertEquals(Reason.INVALID_RECOVERY_KEY, e.getReason());
        assertFalse(String.valueOf(e.getMessage()).contains("correct-horse"));
        assertEquals(0, storage.stores);
    }

    @Test
    void doesNotWriteToAReadOnlyBackend() {
        storage.writable = false;
        char[] recoveryKey = LocalKey.random().toRecoveryKey().toCharArray();
        assertReason(Reason.READ_ONLY, () -> manager.restoreKey(recoveryKey, true));
        assertReason(Reason.READ_ONLY, manager::resetKey);
        assertFalse(manager.getKeyState().writable());
    }

    @Test
    void resetMakesANewKeyWithItsOwnRecoveryKey() throws Exception {
        assertReason(Reason.NO_KEY, manager::resetKey);
        LocalKey old = store.loadOrCreate();
        manager.takeRecoveryKey();

        manager.resetKey();

        EncryptionKeyState state = manager.getKeyState();
        assertNotEquals(old.id(), state.keyId());
        assertFalse(state.recoveryKeyShown());
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void reportsAKeyThatTheSoftwareBackendProtectedBeforeUntilItIsReplaced() throws Exception {
        storage.backendId = "software";
        LocalKey key = store.loadOrCreate();
        assertFalse(manager.getKeyState().exposed());

        // core moved the sealed value to the TPM
        storage.backendId = "cng";
        store = new LocalKeyStore(storage, folder);
        manager = new LocalKeyManager(store, componentContext);
        assertEquals(new EncryptionKeyState(key.id(), false, true, null, null, true), manager.getKeyState());

        manager.resetKey();
        assertFalse(manager.getKeyState().exposed());
    }

    @Test
    void givesTheCommandForAMissingKeyOnlyForSystemd() throws Exception {
        assertNull(manager.getKeyState().setupCommand());
        storage.writable = false;
        assertNull(manager.getKeyState().setupCommand());
        storage.backendId = "systemd-creds";
        String command = String.valueOf(manager.getKeyState().setupCommand());
        assertTrue(command.contains("--name=" + LocalKeyStore.KEY_NAME + " - "));
        assertTrue(command.contains("'[Service]\\nLoadCredentialEncrypted="), command);

        storage.values.put(LocalKeyStore.KEY_NAME, LocalKey.random().toBytes());
        assertNull(manager.getKeyState().setupCommand());
    }

    @Test
    void namesTheServiceThatRunsThisOpenHab() {
        String command = LocalKeyManager.setupCommand("0::/system.slice/openhab-test.service\n");
        assertTrue(command.contains("/etc/systemd/system/openhab-test.service.d/"), command);
        assertTrue(command.endsWith("sudo systemctl restart openhab-test\n"), command);
        assertFalse(command.contains("openhab.service"), command);
        assertTrue(command.contains("sudo test -e /etc/credstore.openhab/" + LocalKeyStore.KEY_NAME + " || head "),
                command);

        // no service, or a name that is not safe in a command
        for (String controlGroup : List.of("", "0::/user.slice/session-3.scope\n",
                "0::/system.slice/a$(id).service\n")) {
            assertTrue(LocalKeyManager.setupCommand(controlGroup).endsWith("sudo systemctl restart openhab\n"));
        }
    }
}
