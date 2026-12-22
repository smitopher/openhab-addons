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
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;

/**
 * The key-encryption key of embedded mode. The platform secure storage seals it, so it exists in plaintext only in
 * openHAB's memory. It encrypts the files that hold the unseal key and the AppRole credentials of the embedded OpenBao
 * server.
 * <p>
 * A writable backend gets a new random key on the first start. A read-only backend, such as <code>systemd-creds</code>,
 * needs root to seal 32 random bytes as the credential {@link #STORAGE_NAME} once.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class EmbeddedKey {

    static final String STORAGE_NAME = "org.openhab.secrets.openbao.embedded";

    static final int KEY_SIZE = 32;
    private static final byte FORMAT_VERSION = 1;
    private static final int IV_SIZE = 12;
    private static final int TAG_BITS = 128;
    private static final String AAD_PREFIX = "openhab-openbao-embedded:";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] key;
    private boolean cleared;

    EmbeddedKey(byte[] key) {
        if (key.length != KEY_SIZE) {
            throw new IllegalArgumentException("The key has " + key.length + " bytes instead of " + KEY_SIZE);
        }
        this.key = key.clone();
    }

    /**
     * Loads the key from the platform secure storage. A writable backend creates it on the first call.
     *
     * @throws EmbeddedException if the key does not exist and the backend is read-only, or the key is not valid
     * @throws PlatformKeyException if the backend cannot load or store the key
     */
    /**
     * Replaces the key in a writable platform secure storage with a new random key, for a reset.
     *
     * @throws PlatformKeyException if the backend cannot store the key
     */
    static EmbeddedKey replace(PlatformSecureStorage storage) throws PlatformKeyException {
        byte[] bytes = new byte[KEY_SIZE];
        RANDOM.nextBytes(bytes);
        try {
            storage.store(STORAGE_NAME, bytes);
            return new EmbeddedKey(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static EmbeddedKey load(PlatformSecureStorage storage) throws EmbeddedException, PlatformKeyException {
        Optional<byte[]> loaded = storage.load(STORAGE_NAME);
        if (loaded.isPresent()) {
            byte[] bytes = loaded.get();
            try {
                if (bytes.length != KEY_SIZE) {
                    throw new EmbeddedException("The credential '" + STORAGE_NAME + "' has " + bytes.length
                            + " bytes. It must hold exactly " + KEY_SIZE + " random bytes.");
                }
                return new EmbeddedKey(bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        }
        if (!storage.isWritable()) {
            throw new EmbeddedException("The platform secure storage '" + storage.getBackendId()
                    + "' is read-only, so root must seal the key of embedded mode once: run 'head -c " + KEY_SIZE
                    + " /dev/urandom | systemd-creds encrypt --with-key=tpm2 --name=" + STORAGE_NAME
                    + " - /etc/credstore.openhab/" + STORAGE_NAME + "', and add 'LoadCredentialEncrypted="
                    + STORAGE_NAME + ":/etc/credstore.openhab/" + STORAGE_NAME + "' to openhab.service.");
        }
        byte[] bytes = new byte[KEY_SIZE];
        RANDOM.nextBytes(bytes);
        try {
            storage.store(STORAGE_NAME, bytes);
            return new EmbeddedKey(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * Encrypts a value. The purpose binds the ciphertext to its use, so a file cannot stand in for another.
     */
    byte[] seal(String purpose, byte[] plaintext) throws EmbeddedException {
        byte[] iv = new byte[IV_SIZE];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, iv, purpose);
            byte[] ciphertext = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(1 + IV_SIZE + ciphertext.length).put(FORMAT_VERSION).put(iv).put(ciphertext)
                    .array();
        } catch (GeneralSecurityException e) {
            throw new EmbeddedException("Cannot encrypt the " + purpose + ": " + e.getMessage(), e);
        }
    }

    /**
     * Decrypts a value from {@link #seal}.
     *
     * @throws WrongKeyException if another key encrypted the value, for example on other hardware
     * @throws EmbeddedException if the value is damaged
     */
    byte[] open(String purpose, byte[] sealed) throws EmbeddedException {
        if (sealed.length < 1 + IV_SIZE + TAG_BITS / 8 || sealed[0] != FORMAT_VERSION) {
            throw new EmbeddedException("The " + purpose + " has an unknown format");
        }
        try {
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, Arrays.copyOfRange(sealed, 1, 1 + IV_SIZE), purpose);
            return cipher.doFinal(sealed, 1 + IV_SIZE, sealed.length - 1 - IV_SIZE);
        } catch (AEADBadTagException e) {
            throw new WrongKeyException("The " + purpose
                    + " was encrypted with another key, for example on other hardware, or it is damaged");
        } catch (GeneralSecurityException e) {
            throw new EmbeddedException("Cannot decrypt the " + purpose + ": " + e.getMessage(), e);
        }
    }

    private synchronized Cipher cipher(int mode, byte[] iv, String purpose) throws GeneralSecurityException {
        if (cleared) {
            // the array holds zeros now, which would be a key that everybody knows
            throw new InvalidKeyException("the key was cleared, because the add-on stops");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD((AAD_PREFIX + purpose).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }

    /**
     * Encrypts a value and writes it to a file that only the owner can read. The file is replaced in one step.
     */
    void writeFile(Path file, String purpose, byte[] plaintext) throws EmbeddedException, IOException {
        byte[] sealed = seal(purpose, plaintext);
        Path temporary = file.resolveSibling(file.getFileName() + ".new");
        Files.deleteIfExists(temporary);
        createOwnerOnly(temporary);
        Files.write(temporary, sealed);
        try {
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Reads and decrypts a file from {@link #writeFile}.
     *
     * @return the value, or an empty {@link Optional} if the file does not exist
     */
    Optional<byte[]> readFile(Path file, String purpose) throws EmbeddedException, IOException {
        if (!Files.exists(file)) {
            return Optional.empty();
        }
        return Optional.of(open(purpose, Files.readAllBytes(file)));
    }

    static void createOwnerOnly(Path file) throws IOException {
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            // Windows has no POSIX permissions: the file inherits the ACL of its folder
            try {
                Files.createFile(file);
            } catch (FileAlreadyExistsException ignored) {
                // created between the two calls
            }
        }
    }

    /**
     * Overwrites the key in memory. The key cannot be used afterwards.
     */
    synchronized void clear() {
        cleared = true;
        Arrays.fill(key, (byte) 0);
    }
}
