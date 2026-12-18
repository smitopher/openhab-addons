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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests {@link SecretName}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SecretNameTest {

    @Test
    void nameWithoutFieldUsesTheDefaultField() {
        SecretName name = SecretName.parse("home/router");
        assertEquals("home/router", name.path());
        assertNull(name.field());
        assertEquals("value", name.fieldOrDefault());
    }

    @Test
    void fieldAfterHashIsSelected() {
        SecretName name = SecretName.parse("home/router#password");
        assertEquals("home/router", name.path());
        assertEquals("password", name.field());
        assertEquals("password", name.fieldOrDefault());
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "/a", "a/", "a//b", "..", "a/../b", "a/./b", "a b", "a?b", "a%2Fb", "#field", "a#",
            "a#b/c", "a#b#c", "a#.." })
    void invalidNamesAreRefused(String name) {
        assertThrows(IllegalArgumentException.class, () -> SecretName.parse(name));
    }

    @ParameterizedTest
    @ValueSource(strings = { "a", "a.b", "a_b-c", "A1/b2/c3", "x#y", "x#y.z_1" })
    void validNamesAreAccepted(String name) {
        assertDoesNotThrow(() -> SecretName.parse(name));
    }
}
