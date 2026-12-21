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

import static org.junit.jupiter.api.Assertions.*;

import java.util.Base64;
import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.openhab.core.secrets.DecryptionException;

/**
 * Tests {@link LocalKey}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalKeyTest {

    private static final String CONTEXT = "hue:bridge:1/password";
    // made with Node.js and Python for the key 00 01 02 ... 1f, so that a change of the format fails here
    private static final String KNOWN_ID = "b5cf0504";
    private static final String KNOWN_VALUE = "v1:b5cf0504:ZGVmZ2hpamtsbW5vK3SsFByKIrNWDS2bv0ipQcLCBgqLbPNyp9GsSPujpUizyveMUTsNreM4MOrZwLHv";
    private static final String KNOWN_RECOVERY_KEY = "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPW-GDON";

    private final LocalKey key = LocalKey.random();

    private static LocalKey knownKey() {
        byte[] bytes = new byte[LocalKey.KEY_LENGTH];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) i;
        }
        return new LocalKey(bytes);
    }

    private String encrypt(String plaintext) {
        return key.encrypt(plaintext.toCharArray(), CONTEXT);
    }

    @Test
    void readsAValueOfAnotherImplementation() throws DecryptionException {
        assertEquals(KNOWN_ID, knownKey().id());
        assertEquals("correct-horse-ü", new String(knownKey().decrypt(KNOWN_VALUE, CONTEXT)));
        assertEquals(KNOWN_RECOVERY_KEY, knownKey().toRecoveryKey());
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "x", "correct-horse", "0123456789012345678901234567890",
            "01234567890123456789012345678901", "umlaut ü, euro €, emoji 😀", "ends with a zero\0", "${SECRET:x}" })
    void encryptsAndDecrypts(String plaintext) throws DecryptionException {
        assertEquals(plaintext, new String(key.decrypt(encrypt(plaintext), CONTEXT)));
    }

    @Test
    void doesNotChangeThePlaintextArray() {
        char[] plaintext = "correct-horse".toCharArray();
        key.encrypt(plaintext, CONTEXT);
        assertEquals("correct-horse", new String(plaintext));
    }

    @Test
    void sameValueIsEncryptedDifferentlyEachTime() {
        assertNotEquals(encrypt("correct-horse"), encrypt("correct-horse"));
    }

    @Test
    void hidesTheLengthOfAShortValue() {
        assertEquals(encrypt("x").length(), encrypt("correct-horse-battery").length());
    }

    @Test
    void refusesAValueOfAnotherParameter() {
        String value = encrypt("correct-horse");
        assertThrows(DecryptionException.class, () -> key.decrypt(value, "hue:bridge:2/password"));
    }

    @Test
    void namesTheKeyThatAValueNeeds() {
        LocalKey other = LocalKey.random();
        String value = encrypt("correct-horse");
        DecryptionException e = assertThrows(DecryptionException.class, () -> other.decrypt(value, CONTEXT));
        assertTrue(String.valueOf(e.getMessage()).contains(key.id()));
        assertTrue(String.valueOf(e.getMessage()).contains(other.id()));
    }

    @Test
    void refusesAChangeInEachByte() {
        String value = encrypt("correct-horse");
        String prefix = value.substring(0, value.lastIndexOf(':') + 1);
        byte[] data = Base64.getUrlDecoder().decode(value.substring(prefix.length()));
        for (int i = 0; i < data.length; i++) {
            byte[] changed = data.clone();
            changed[i] ^= 1;
            String damaged = prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(changed);
            assertThrows(DecryptionException.class, () -> key.decrypt(damaged, CONTEXT));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "v1", "v2:b5cf0504:AAAA", "v1:b5cf0504:", "v1:b5cf0504:AAAA", "v1:b5cf0504:A",
            "v1:b5cf0504:not base64" })
    void refusesAMalformedValue(String value) {
        assertThrows(DecryptionException.class, () -> knownKey().decrypt(value, CONTEXT));
    }

    @Test
    void refusesAKeyWithAWrongLength() {
        assertThrows(IllegalArgumentException.class, () -> new LocalKey(new byte[31]));
    }

    @Test
    void readsItsRecoveryKeyAsAPersonTypesIt() {
        String recoveryKey = key.toRecoveryKey();
        assertArrayEquals(key.toBytes(), LocalKey.fromRecoveryKey(recoveryKey).toBytes());
        assertArrayEquals(key.toBytes(), LocalKey
                .fromRecoveryKey(" " + recoveryKey.toLowerCase(Locale.ROOT).replace('-', ' ') + "\n").toBytes());
    }

    @Test
    void refusesARecoveryKeyWithATypingError() {
        char[] text = KNOWN_RECOVERY_KEY.toCharArray();
        for (int i = 0; i < text.length; i++) {
            if (text[i] != '-') {
                char[] changed = text.clone();
                changed[i] = text[i] == 'A' ? 'B' : 'A';
                assertThrows(IllegalArgumentException.class, () -> LocalKey.fromRecoveryKey(new String(changed)));
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "AAAQ", "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPW-GDO",
            "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPW-GDONA", "not a key 0189" })
    void refusesAnIncompleteRecoveryKeyWithoutRepeatingIt(String text) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> LocalKey.fromRecoveryKey(text));
        assertTrue(text.isEmpty() || !String.valueOf(e.getMessage()).contains(text));
    }
}
