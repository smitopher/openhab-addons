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

import java.nio.file.Path;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.SecretProviderException;

/**
 * Tests {@link LocalEncryptionProvider} and {@link LocalKeyStore}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalEncryptionProviderTest {

    private static final String CONTEXT = "hue:bridge:1/password";

    private @TempDir @NonNullByDefault({}) Path folder;
    private final MemoryStorage storage = new MemoryStorage();

    private LocalEncryptionProvider provider(MemoryStorage storage) {
        return new LocalEncryptionProvider(new LocalKeyStore(storage, folder));
    }

    private static String encrypt(LocalEncryptionProvider provider) throws SecretProviderException {
        return provider.encrypt("correct-horse".toCharArray(), CONTEXT);
    }

    @Test
    void createsTheKeyOnTheFirstEncryptionAndKeepsIt() throws Exception {
        LocalEncryptionProvider provider = provider(storage);
        assertEquals(0, storage.stores);
        String value = encrypt(provider);
        encrypt(provider);
        assertEquals(1, storage.stores);

        // a new instance, as after a restart
        assertEquals("correct-horse", new String(provider(storage).decrypt(value, CONTEXT)));
    }

    @Test
    void doesNotCreateAKeyToDecrypt() throws Exception {
        String value = encrypt(provider(new MemoryStorage()));
        SecretProviderException e = assertThrows(SecretProviderException.class,
                () -> provider(storage).decrypt(value, CONTEXT));
        // the reference waits for a key, so it is not a wrong value
        assertFalse(e instanceof DecryptionException);
        assertEquals(0, storage.stores);
    }

    @Test
    void neverReplacesAKeyThatCannotBeOpened() throws Exception {
        String value = encrypt(provider(storage));
        storage.broken = true;
        LocalEncryptionProvider provider = provider(storage);

        assertThrows(SecretProviderException.class, () -> encrypt(provider));
        SecretProviderException e = assertThrows(SecretProviderException.class, () -> provider.decrypt(value, CONTEXT));
        assertFalse(e instanceof DecryptionException);
        assertEquals(1, storage.stores);

        storage.broken = false;
        assertEquals("correct-horse", new String(provider.decrypt(value, CONTEXT)));
    }

    @Test
    void neverReplacesAValueThatIsNotAKey() {
        storage.values.put(LocalKeyStore.KEY_NAME, new byte[5]);
        assertThrows(SecretProviderException.class, () -> encrypt(provider(storage)));
        assertEquals(0, storage.stores);
    }

    @Test
    void reportsAValueOfAnotherHost() throws Exception {
        String value = encrypt(provider(new MemoryStorage()));
        LocalEncryptionProvider provider = provider(storage);
        encrypt(provider);
        assertThrows(DecryptionException.class, () -> provider.decrypt(value, CONTEXT));
    }

    @Test
    void asksForAnAdministratorWithAReadOnlyBackend() {
        storage.writable = false;
        SecretProviderException e = assertThrows(SecretProviderException.class, () -> encrypt(provider(storage)));
        assertTrue(String.valueOf(e.getMessage()).contains("administrator"));
    }

    @Test
    void usesAKeyThatAnAdministratorSealed() throws Exception {
        storage.writable = false;
        storage.values.put(LocalKeyStore.KEY_NAME, LocalKey.random().toBytes());
        LocalEncryptionProvider provider = provider(storage);
        assertEquals("correct-horse", new String(provider.decrypt(encrypt(provider), CONTEXT)));
    }

    @Test
    void remembersPerKeyThatTheRecoveryKeyWasShown() throws Exception {
        LocalKeyStore store = new LocalKeyStore(storage, folder);
        LocalKey key = store.loadOrCreate();
        assertFalse(store.isRecoveryShown(key));
        store.setRecoveryShown(key);
        assertTrue(new LocalKeyStore(storage, folder).isRecoveryShown(key));
        assertFalse(store.isRecoveryShown(LocalKey.random()));
    }
}
