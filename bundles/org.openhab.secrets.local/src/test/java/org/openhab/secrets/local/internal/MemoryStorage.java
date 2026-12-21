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

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;

/**
 * A platform secure storage in memory.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class MemoryStorage implements PlatformSecureStorage {

    final Map<String, byte[]> values = new HashMap<>();
    String backendId = "cng";
    boolean writable = true;
    boolean broken;
    int stores;

    @Override
    public String getBackendId() {
        return backendId;
    }

    @Override
    public boolean isWritable() {
        return writable;
    }

    @Override
    public Optional<byte[]> load(String name) throws PlatformKeyException {
        if (broken) {
            throw new PlatformKeyException("the TPM does not open it");
        }
        return Optional.ofNullable(values.get(name)).map(byte[]::clone);
    }

    @Override
    public void store(String name, byte[] plaintext) {
        if (!writable) {
            throw new UnsupportedOperationException();
        }
        stores++;
        broken = false;
        values.put(name, plaintext.clone());
    }
}
