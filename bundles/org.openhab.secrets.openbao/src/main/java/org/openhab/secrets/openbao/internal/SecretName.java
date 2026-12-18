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

import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * The name of a secret in the KV engine: a path, and optionally the field after <code>#</code>, for example
 * <code>home/router#password</code>.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
record SecretName(String path, @Nullable String field) {

    /** The field that holds the value when the name does not select a field. */
    static final String DEFAULT_FIELD = "value";

    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_.-]+");

    /**
     * Parses a name.
     *
     * @param name the name, for example <code>home/router#password</code>
     * @return the parsed name
     * @throws IllegalArgumentException if the path or the field is not valid
     */
    static SecretName parse(String name) {
        int hash = name.indexOf('#');
        String path = hash < 0 ? name : name.substring(0, hash);
        String field = hash < 0 ? null : name.substring(hash + 1);
        if (!isValidPath(path)) {
            throw new IllegalArgumentException("The secret name '" + name
                    + "' is not valid. Use path segments of letters, digits, '.', '_' and '-', separated by '/'.");
        }
        if (field != null && !isValidSegment(field)) {
            throw new IllegalArgumentException(
                    "The field in the secret name '" + name + "' is not valid. Use letters, digits, '.', '_' and '-'.");
        }
        return new SecretName(path, field);
    }

    /**
     * @return the selected field, or {@link #DEFAULT_FIELD}
     */
    String fieldOrDefault() {
        String selected = field;
        return selected == null ? DEFAULT_FIELD : selected;
    }

    /**
     * Checks a path such as a mount or a KV path. A valid path can be put into a URL as it is.
     *
     * @param path the path
     * @return <code>true</code> if each segment has only letters, digits, '.', '_' and '-' and is not '.' or '..'
     */
    static boolean isValidPath(String path) {
        if (path.isEmpty()) {
            return false;
        }
        for (String segment : path.split("/", -1)) {
            if (!isValidSegment(segment)) {
                return false;
            }
        }
        return true;
    }

    static boolean isValidSegment(String segment) {
        return SEGMENT.matcher(segment).matches() && !".".equals(segment) && !"..".equals(segment);
    }
}
