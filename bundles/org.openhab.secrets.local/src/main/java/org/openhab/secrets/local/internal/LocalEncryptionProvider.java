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

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.SecretProviderException;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Encrypts and decrypts <code>${ENCRYPTED:local/...}</code> values with the key of this host.
 * <p>
 * The provider is registered only while the platform secure storage is available, so Things with encrypted values start
 * as soon as the storage is there.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(name = LocalEncryptionProvider.COMPONENT_NAME, service = EncryptionProvider.class, immediate = true)
public class LocalEncryptionProvider implements EncryptionProvider {

    static final String PROVIDER_ID = "local";
    static final String COMPONENT_NAME = "org.openhab.secrets.local.provider";

    private final Logger logger = LoggerFactory.getLogger(LocalEncryptionProvider.class);
    private final LocalKeyStore keyStore;
    private final Set<String> reportedKeyIds = ConcurrentHashMap.newKeySet();

    @Activate
    public LocalEncryptionProvider(final @Reference LocalKeyStore keyStore) {
        this.keyStore = keyStore;
        try {
            keyStore.load().filter(key -> !keyStore.isRecoveryShown(key))
                    .ifPresent(key -> logger.warn("Nobody saw the recovery key for local encryption yet. Run"
                            + " 'openhab:local recovery' in the console, and keep the key offline. Without it, the"
                            + " encrypted values are lost when this host fails."));
        } catch (PlatformKeyException e) {
            logger.warn("Cannot open the key for local encryption: {}", e.getMessage());
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String encrypt(char[] plaintext, String context) throws SecretProviderException {
        try {
            return keyStore.loadOrCreate().encrypt(plaintext, context);
        } catch (PlatformKeyException e) {
            throw new SecretProviderException("Cannot encrypt: " + e.getMessage(), e);
        }
    }

    @Override
    public char[] decrypt(String ciphertext, String context) throws SecretProviderException {
        String keyId = LocalKey.keyIdOf(ciphertext);
        LocalKey key;
        try {
            key = keyStore.load().orElse(null);
        } catch (PlatformKeyException e) {
            throw new SecretProviderException("Cannot open the key for local encryption: " + e.getMessage(), e);
        }
        if (key == null || !key.id().equals(keyId)) {
            // core reports only a reason in the status of the Thing, which does not say what to do
            if (reportedKeyIds.add(keyId)) {
                logger.warn(
                        "The configuration has values that need the key {} for local encryption, but this host has"
                                + " {}. Run 'openhab:local restore' in the console with the recovery key of {}.",
                        keyId, key == null ? "no key" : "the key " + key.id(), keyId);
            }
            if (key == null) {
                throw new SecretProviderException("This host has no key for local encryption");
            }
            throw new DecryptionException(
                    "The value needs the key " + keyId + ", but this host has the key " + key.id());
        }
        return key.decrypt(ciphertext, context);
    }
}
