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
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyManager;
import org.openhab.core.secrets.EncryptionKeyState;

/**
 * Shows the state of the OpenBao server in the Main UI, and returns the recovery key of the embedded server once. The
 * embedded server creates its keys itself on the first start. A restore does not exist yet, and a reset deletes every
 * secret, so it stays a
 * console command.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoKeyManager implements EncryptionKeyManager {

    private final OpenBaoProvider provider;

    OpenBaoKeyManager(OpenBaoProvider provider) {
        this.provider = provider;
    }

    @Override
    public String getProviderId() {
        return provider.getId();
    }

    @Override
    public EncryptionKeyState getKeyState() {
        return provider.getKeyState();
    }

    @Override
    public void createKey() throws EncryptionKeyException {
        throw new EncryptionKeyException(Reason.READ_ONLY, "OpenBao creates its key by itself when it starts.");
    }

    @Override
    public char[] takeRecoveryKey() throws EncryptionKeyException {
        Optional<String> recoveryKey;
        try {
            recoveryKey = provider.takeRecoveryKey();
        } catch (EmbeddedException | IOException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
        return recoveryKey.orElseThrow(() -> new EncryptionKeyException(Reason.ALREADY_SHOWN,
                "The recovery key was already shown, and openHAB no longer has a copy.")).toCharArray();
    }

    @Override
    public void restoreKey(char[] recoveryKey, boolean replace) throws EncryptionKeyException {
        throw new EncryptionKeyException(Reason.READ_ONLY, "openHAB cannot restore OpenBao with its recovery key yet.");
    }

    @Override
    public void resetKey() throws EncryptionKeyException {
        throw new EncryptionKeyException(Reason.READ_ONLY,
                "A reset of OpenBao deletes every secret. Run 'openhab:openbao reset' in the console.");
    }
}
