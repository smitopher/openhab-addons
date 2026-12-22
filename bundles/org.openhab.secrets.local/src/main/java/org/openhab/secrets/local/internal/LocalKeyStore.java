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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.OpenHAB;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SystemdCredentialSetup;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps the key of the add-on in the platform secure storage. The component exists only while the storage is
 * available.
 * <p>
 * The add-on never replaces a key by itself, because the values in the configuration are lost without their key.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = LocalKeyStore.class)
public class LocalKeyStore {

    static final String KEY_NAME = "org.openhab.secrets.local";
    static final String SHOWN_FILE = "recovery-shown";
    static final String EXPOSED_FILE = "software-key";
    private static final String SOFTWARE_BACKEND = "software";

    private final Logger logger = LoggerFactory.getLogger(LocalKeyStore.class);
    private final PlatformSecureStorage storage;
    private final Path folder;

    private @Nullable LocalKey cachedKey;

    @Activate
    public LocalKeyStore(final @Reference PlatformSecureStorage storage) {
        this(storage, Path.of(OpenHAB.getUserDataFolder(), "secrets", "local"));
    }

    LocalKeyStore(PlatformSecureStorage storage, Path folder) {
        this.storage = storage;
        this.folder = folder;
    }

    String backendId() {
        return storage.getBackendId();
    }

    boolean isWritable() {
        return storage.isWritable();
    }

    /**
     * @return the key, or an empty {@link Optional} if this host has no key yet
     * @throws PlatformKeyException if a key exists but cannot be opened
     */
    synchronized Optional<LocalKey> load() throws PlatformKeyException {
        LocalKey key = cachedKey;
        if (key == null) {
            Optional<byte[]> stored = storage.load(KEY_NAME);
            if (stored.isEmpty()) {
                return Optional.empty();
            }
            byte[] bytes = stored.get();
            try {
                key = new LocalKey(bytes);
            } catch (IllegalArgumentException e) {
                throw new PlatformKeyException(
                        "The value '" + KEY_NAME + "' is not a key of this add-on: " + e.getMessage(), e);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
            cachedKey = key;
            recordExposure(key);
        }
        return Optional.of(key);
    }

    /**
     * @return the commands with which root creates the key, or <code>null</code> if openHAB can create it
     */
    @Nullable
    String setupCommands(String dropInName) {
        return SystemdCredentialSetup.getCommands(storage, KEY_NAME, dropInName);
    }

    /**
     * Creates the key if this host has none.
     *
     * @return <code>false</code> if this host has a key already
     * @throws PlatformKeyException if a key exists but cannot be opened, or if the new key cannot be stored
     */
    synchronized boolean create() throws PlatformKeyException {
        if (load().isPresent()) {
            return false;
        }
        loadOrCreate();
        return true;
    }

    synchronized LocalKey loadOrCreate() throws PlatformKeyException {
        Optional<LocalKey> existing = load();
        if (existing.isPresent()) {
            return existing.get();
        }
        LocalKey key = LocalKey.random();
        store(key);
        logger.info("Created the key {} for local encryption. Show its recovery key in the Main UI under Settings,"
                + " Secrets, and keep it offline.", key.id());
        return key;
    }

    /**
     * Stores a key and replaces the existing one.
     */
    synchronized void store(LocalKey key) throws PlatformKeyException {
        if (!storage.isWritable()) {
            throw new PlatformKeyException("openHAB cannot write to the backend '" + storage.getBackendId()
                    + "'. An administrator must seal the key '" + KEY_NAME + "', see the README of the add-on.");
        }
        byte[] bytes = key.toBytes();
        try {
            storage.store(KEY_NAME, bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        cachedKey = key;
        recordExposure(key);
    }

    /**
     * Records the id of a key that the software backend protects. Core moves the key to hardware later, but an older
     * copy of the user data still opens it.
     */
    private void recordExposure(LocalKey key) {
        if (SOFTWARE_BACKEND.equals(storage.getBackendId()) && !isRecorded(EXPOSED_FILE, key)) {
            try {
                record(EXPOSED_FILE, key);
            } catch (IOException e) {
                logger.warn("Cannot record that the software backend protects the key {}: {}", key.id(),
                        e.getMessage());
            }
        }
    }

    /**
     * @return <code>true</code> if hardware protects this key now, but the software backend protected it before
     */
    synchronized boolean isExposed(LocalKey key) {
        return !SOFTWARE_BACKEND.equals(storage.getBackendId()) && isRecorded(EXPOSED_FILE, key);
    }

    /**
     * @return <code>true</code> if a person already saw the recovery key of this key
     */
    synchronized boolean isRecoveryShown(LocalKey key) {
        return isRecorded(SHOWN_FILE, key);
    }

    synchronized void setRecoveryShown(LocalKey key) throws IOException {
        record(SHOWN_FILE, key);
    }

    private boolean isRecorded(String fileName, LocalKey key) {
        try {
            Path file = folder.resolve(fileName);
            return Files.exists(file) && key.id().equals(Files.readString(file).trim());
        } catch (IOException e) {
            logger.debug("Cannot read {}: {}", fileName, e.getMessage());
            return false;
        }
    }

    private void record(String fileName, LocalKey key) throws IOException {
        Files.createDirectories(folder);
        Files.writeString(folder.resolve(fileName), key.id());
    }
}
