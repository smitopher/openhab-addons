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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.SecretProviderException;

/**
 * Thrown when a request to OpenBao fails. The message never contains a secret value or a token.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoException extends SecretProviderException {

    /** The status of a request that got no HTTP response. */
    static final int NO_RESPONSE = 0;

    private static final long serialVersionUID = 1L;

    private final int status;

    OpenBaoException(int status, String message) {
        super(message);
        this.status = status;
    }

    OpenBaoException(String message, @Nullable Throwable cause) {
        super(message, cause);
        this.status = NO_RESPONSE;
    }

    /**
     * @return the HTTP status, or {@link #NO_RESPONSE}
     */
    int getStatus() {
        return status;
    }

    /**
     * @return <code>true</code> if this is the answer of OpenBao to a login with credentials that it does not accept
     */
    boolean isLoginRefused() {
        return status == 400 || status == 403;
    }
}
