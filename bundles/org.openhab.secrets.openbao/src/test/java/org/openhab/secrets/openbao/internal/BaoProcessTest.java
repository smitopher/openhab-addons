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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HashSet;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;

/**
 * Tests {@link BaoProcess} without a server. {@link EmbeddedServerTest} covers the rest.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class BaoProcessTest {

    @Test
    void doesNotGiveSettingsAndTheMasterPasswordToTheServer() {
        Set<String> names = new HashSet<>(
                Set.of("PATH", "BAO_ADDR", "VAULT_TOKEN", "OPENHAB_SECRETS_PASSWORD", "OPENHAB_CONF"));
        BaoProcess.removeVariables(names);
        assertEquals(Set.of("PATH", "OPENHAB_CONF"), names);
    }
}
