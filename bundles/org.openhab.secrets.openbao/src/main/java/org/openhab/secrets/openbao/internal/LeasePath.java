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

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * The name of a secret with a lease, for example <code>lease:database/creds/iot</code>. The part after the colon is the
 * path of the credentials in OpenBao. Only the paths that create or read credentials of a role are valid, so a
 * reference
 * cannot read anything else. Names in the KV engine cannot contain a colon.
 *
 * @param path the path, for example <code>database/creds/iot</code>
 * @param fixed <code>true</code> if the role has one permanent login, and OpenBao only changes its password
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
record LeasePath(String path, boolean fixed) {

    static final String PREFIX = "lease:";

    // database engine: creds and static-creds, LDAP engine: creds and static-cred, RabbitMQ engine: creds
    private static final Pattern PATH = Pattern.compile(".+/(creds|static-creds|static-cred)/[^/]+");

    /**
     * @throws IllegalArgumentException if the name is not valid
     */
    static LeasePath parse(String name) {
        String path = name.startsWith(PREFIX) ? name.substring(PREFIX.length()) : "";
        Matcher matcher = PATH.matcher(path);
        if (!SecretName.isValidPath(path) || !matcher.matches()) {
            throw new IllegalArgumentException("The secret name '" + name
                    + "' is not valid. Use 'lease:<mount>/creds/<role>', 'lease:<mount>/static-creds/<role>' or 'lease:<mount>/static-cred/<role>'.");
        }
        return new LeasePath(path, !"creds".equals(matcher.group(1)));
    }
}
