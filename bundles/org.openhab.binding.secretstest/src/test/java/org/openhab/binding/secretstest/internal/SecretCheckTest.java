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
package org.openhab.binding.secretstest.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.binding.secretstest.internal.SecretCheck.Result;

/**
 * Tests {@link SecretCheck}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SecretCheckTest {

    // printf %s correct-horse | sha256sum
    private static final String HASH = "9dca666eb54730714630d1519264a7bf1eeaad00b8f2edc90d3ecbfad928d163";

    @Test
    void matchingHashMatches() {
        SecretCheck check = SecretCheck.of("correct-horse", HASH);
        assertEquals(Result.MATCH, check.result());
        assertEquals(HASH.substring(0, 8), check.fingerprint());
        assertEquals(HASH.substring(0, 8) + " match", check.describe());
    }

    @Test
    void hashIsComparedWithoutCaseAndSurroundingSpace() {
        assertEquals(Result.MATCH,
                SecretCheck.of("correct-horse", "  " + HASH.toUpperCase(Locale.ROOT) + "\n").result());
    }

    @Test
    void sha256sumOutputIsAccepted() {
        assertEquals(Result.MATCH, SecretCheck.of("correct-horse", HASH + "  -\n").result());
    }

    @Test
    void otherValueDoesNotMatch() {
        SecretCheck check = SecretCheck.of("correct-horse!", HASH);
        assertEquals(Result.MISMATCH, check.result());
        assertEquals(check.fingerprint() + " mismatch", check.describe());
    }

    @Test
    void unresolvedReferenceDoesNotMatch() {
        assertEquals(Result.MISMATCH, SecretCheck.of("${SECRET:openbao/test/router#password}", HASH).result());
    }

    @Test
    void malformedExpectedHashDoesNotMatch() {
        assertEquals(Result.MISMATCH, SecretCheck.of("correct-horse", "not-hex").result());
        assertEquals(Result.MISMATCH, SecretCheck.of("correct-horse", HASH.substring(2)).result());
    }

    @Test
    void missingExpectedHashIsNotChecked() {
        assertEquals(Result.NOT_CHECKED, SecretCheck.of("correct-horse", null).result());
        assertEquals(Result.NOT_CHECKED, SecretCheck.of("correct-horse", " ").result());
        assertEquals(HASH.substring(0, 8), SecretCheck.of("correct-horse", null).describe());
    }
}
