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
 * Tests for {@link LeasePath}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LeasePathTest {

    @Test
    void validPaths() {
        assertEquals(new LeasePath("database/creds/iot", false), LeasePath.parse("lease:database/creds/iot"));
        assertEquals(new LeasePath("home/db/static-creds/iot", true),
                LeasePath.parse("lease:home/db/static-creds/iot"));
        assertEquals(new LeasePath("ldap/static-cred/iot", true), LeasePath.parse("lease:ldap/static-cred/iot"));
    }

    @ParameterizedTest
    @ValueSource(strings = { "database/creds/iot", "lease:", "lease:database/creds", "lease:database/creds/",
            "lease:/creds/iot", "lease:creds/iot", "lease:secret/data/iot", "lease:database/creds/../config/iot",
            "lease:database/creds/iot?x=1", "lease:database/creds/iot/more", "lease:database/creds/lease:iot",
            "lease:sys/leases/lookup" })
    void otherPathsAreRefused(String name) {
        assertThrows(IllegalArgumentException.class, () -> LeasePath.parse(name));
    }
}
