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

import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformSecureStorage;

/**
 * Tests {@link EmbeddedKey}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class EmbeddedKeyTest {

    private @TempDir @NonNullByDefault({}) Path folder;

    static class MemoryStorage implements PlatformSecureStorage {
        final Map<String, byte[]> values = new HashMap<>();
        private final boolean writable;

        MemoryStorage(boolean writable) {
            this.writable = writable;
        }

        @Override
        public String getBackendId() {
            return writable ? "memory" : "systemd-creds";
        }

        @Override
        public boolean isWritable() {
            return writable;
        }

        @Override
        public Optional<byte[]> load(String name) {
            byte[] value = values.get(name);
            return value == null ? Optional.empty() : Optional.of(value.clone());
        }

        @Override
        public void store(String name, byte[] plaintext) {
            values.put(name, plaintext.clone());
        }
    }

    private static byte[] bytes(int value) {
        byte[] key = new byte[EmbeddedKey.KEY_SIZE];
        Arrays.fill(key, (byte) value);
        return key;
    }

    @Test
    void sealedValueOpensWithTheSamePurpose() throws Exception {
        EmbeddedKey key = new EmbeddedKey(bytes(1));
        byte[] sealed = key.seal("state", "secret".getBytes(StandardCharsets.UTF_8));
        assertFalse(new String(sealed, StandardCharsets.ISO_8859_1).contains("secret"));
        assertEquals("secret", new String(key.open("state", sealed), StandardCharsets.UTF_8));
    }

    @Test
    void otherPurposeOrKeyIsRefused() throws Exception {
        byte[] sealed = new EmbeddedKey(bytes(1)).seal("state", new byte[] { 1, 2, 3 });
        assertThrows(WrongKeyException.class, () -> new EmbeddedKey(bytes(1)).open("recovery", sealed));
        assertThrows(WrongKeyException.class, () -> new EmbeddedKey(bytes(2)).open("state", sealed));
    }

    @Test
    void clearedKeyDoesNotEncryptWithZeros() {
        EmbeddedKey key = new EmbeddedKey(bytes(1));
        key.clear();
        assertThrows(EmbeddedException.class, () -> key.seal("state", new byte[] { 1, 2, 3 }));
    }

    @Test
    void damagedValueIsRefused() throws Exception {
        EmbeddedKey key = new EmbeddedKey(bytes(1));
        byte[] sealed = key.seal("state", new byte[] { 1, 2, 3 });
        sealed[sealed.length - 1] ^= 1;
        assertThrows(WrongKeyException.class, () -> key.open("state", sealed));
        assertThrows(EmbeddedException.class, () -> key.open("state", new byte[] { 9, 9 }));
    }

    @Test
    void writableStorageCreatesTheKeyOnce() throws Exception {
        MemoryStorage storage = new MemoryStorage(true);
        Path file = folder.resolve("state.sealed");
        EmbeddedKey.load(storage).writeFile(file, "state", new byte[] { 4, 5 });
        assertEquals(EmbeddedKey.KEY_SIZE, Objects.requireNonNull(storage.values.get(EmbeddedKey.STORAGE_NAME)).length);
        // a second start loads the same key
        assertArrayEquals(new byte[] { 4, 5 }, EmbeddedKey.load(storage).readFile(file, "state").orElseThrow());
        assertEquals(1, storage.values.size());
    }

    @Test
    void readOnlyStorageWithoutKeyExplainsTheRootStep() {
        EmbeddedException e = assertThrows(EmbeddedException.class, () -> EmbeddedKey.load(new MemoryStorage(false)));
        String message = String.valueOf(e.getMessage());
        assertTrue(message.contains("systemd-creds encrypt --with-key=tpm2 --name=" + EmbeddedKey.STORAGE_NAME),
                message);
        assertTrue(message.contains("LoadCredentialEncrypted=" + EmbeddedKey.STORAGE_NAME), message);
    }

    @Test
    void readOnlyStorageUsesTheKeyThatRootSealed() throws Exception {
        MemoryStorage storage = new MemoryStorage(false);
        storage.values.put(EmbeddedKey.STORAGE_NAME, bytes(7));
        byte[] sealed = EmbeddedKey.load(storage).seal("state", new byte[] { 1 });
        assertArrayEquals(new byte[] { 1 }, new EmbeddedKey(bytes(7)).open("state", sealed));
    }

    @Test
    void keyOfWrongSizeIsRefused() {
        MemoryStorage storage = new MemoryStorage(false);
        storage.values.put(EmbeddedKey.STORAGE_NAME, new byte[] { 1, 2, 3 });
        assertThrows(EmbeddedException.class, () -> EmbeddedKey.load(storage));
    }

    @Test
    void missingFileIsEmpty() throws Exception {
        assertTrue(new EmbeddedKey(bytes(1)).readFile(folder.resolve("none"), "state").isEmpty());
    }

    @Test
    void fileIsReadableOnlyByTheOwner() throws Exception {
        Path file = folder.resolve("state.sealed");
        EmbeddedKey key = new EmbeddedKey(bytes(1));
        key.writeFile(file, "state", new byte[] { 1 });
        key.writeFile(file, "state", new byte[] { 2 });
        assertArrayEquals(new byte[] { 2 }, key.readFile(file, "state").orElseThrow());
        assertFalse(Files.exists(folder.resolve("state.sealed.new")));
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
    }
}
