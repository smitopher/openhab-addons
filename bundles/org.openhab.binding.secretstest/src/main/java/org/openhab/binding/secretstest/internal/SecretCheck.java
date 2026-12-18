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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Compares a resolved secret with an expected SHA-256 hash, so a test can check the value without showing it.
 *
 * @param fingerprint the first 8 hex digits of the hash of the secret
 * @param result the result of the comparison
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
record SecretCheck(String fingerprint, Result result) {

    enum Result {
        /** The hash matches the expected hash. */
        MATCH,
        /** The hash does not match the expected hash. */
        MISMATCH,
        /** No expected hash is configured. */
        NOT_CHECKED
    }

    private static final int FINGERPRINT_LENGTH = 8;

    static SecretCheck of(String secret, @Nullable String expectedSha256) {
        byte[] hash = sha256(secret);
        String fingerprint = HexFormat.of().formatHex(hash, 0, FINGERPRINT_LENGTH / 2);
        // sha256sum prints "<hash> -", so only the first word counts
        String[] words = expectedSha256 == null ? new String[0] : expectedSha256.strip().split("\\s+", 2);
        String expected = words.length == 0 ? "" : words[0].toLowerCase(Locale.ROOT);
        if (expected.isEmpty()) {
            return new SecretCheck(fingerprint, Result.NOT_CHECKED);
        }
        byte[] expectedHash;
        try {
            expectedHash = HexFormat.of().parseHex(expected);
        } catch (IllegalArgumentException e) {
            return new SecretCheck(fingerprint, Result.MISMATCH);
        }
        return new SecretCheck(fingerprint, MessageDigest.isEqual(hash, expectedHash) ? Result.MATCH : Result.MISMATCH);
    }

    /**
     * @return the fingerprint and the result, as the channels show them
     */
    String describe() {
        return switch (result) {
            case MATCH -> fingerprint + " match";
            case MISMATCH -> fingerprint + " mismatch";
            case NOT_CHECKED -> fingerprint;
        };
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            // every Java platform supports SHA-256
            throw new IllegalStateException(e);
        }
    }
}
