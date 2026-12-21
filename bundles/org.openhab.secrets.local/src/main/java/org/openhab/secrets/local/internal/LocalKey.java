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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.DecryptionException;

/**
 * The key of the add-on, with the format of its encrypted values and of its recovery key.
 * <p>
 * An encrypted value is <code>v1:&lt;key id&gt;:&lt;data&gt;</code>. The data is the nonce, the ciphertext and the tag
 * of AES-256-GCM in Base64 for URLs. The associated data is <code>v1:&lt;key id&gt;:&lt;context&gt;</code>, so a value
 * works only for the parameter that it was encrypted for. The plaintext is padded, so that a value in a public
 * repository does not show the length of a password.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalKey {

    static final int KEY_LENGTH = 32;

    private static final String VERSION = "v1";
    private static final Pattern VALUE_PATTERN = Pattern.compile("v1:([0-9a-f]{8}):([A-Za-z0-9_-]+)");
    private static final String KEY_ID_LABEL = "org.openhab.secrets.local key id";
    private static final int KEY_ID_LENGTH = 4;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int PADDED_BLOCK = 32;
    private static final byte PADDING_START = (byte) 0x80;

    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int CHECKSUM_LENGTH = 3;
    private static final int RECOVERY_LENGTH = (KEY_LENGTH + CHECKSUM_LENGTH) * 8 / 5;
    private static final int RECOVERY_GROUP = 4;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] key;
    private final String id;

    /**
     * @param key the 32 bytes of the key. The caller can clear the array.
     * @throws IllegalArgumentException if the length is wrong
     */
    LocalKey(byte[] key) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("The key has " + key.length + " bytes instead of " + KEY_LENGTH);
        }
        this.key = key.clone();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(this.key, "HmacSHA256"));
            id = HexFormat.of().formatHex(mac.doFinal(KEY_ID_LABEL.getBytes(StandardCharsets.US_ASCII)), 0,
                    KEY_ID_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    static LocalKey random() {
        byte[] bytes = new byte[KEY_LENGTH];
        RANDOM.nextBytes(bytes);
        try {
            return new LocalKey(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * @return a short name for the key. It does not reveal the key.
     */
    String id() {
        return id;
    }

    /**
     * @return a copy of the key, which the caller clears
     */
    byte[] toBytes() {
        return key.clone();
    }

    /**
     * Returns the id of the key that encrypted a value.
     *
     * @throws DecryptionException if the value does not have the format of this add-on
     */
    static String keyIdOf(String value) throws DecryptionException {
        return parse(value).group(1);
    }

    private static Matcher parse(String value) throws DecryptionException {
        Matcher matcher = VALUE_PATTERN.matcher(value);
        if (!matcher.matches()) {
            throw new DecryptionException("The encrypted value is damaged, or a newer version of the add-on made it");
        }
        return matcher;
    }

    String encrypt(char[] plaintext, String context) {
        byte[] padded = pad(plaintext);
        try {
            byte[] nonce = new byte[NONCE_LENGTH];
            RANDOM.nextBytes(nonce);
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, nonce, 0, context);
            byte[] data = Arrays.copyOf(nonce, NONCE_LENGTH + padded.length + TAG_LENGTH);
            cipher.doFinal(padded, 0, padded.length, data, NONCE_LENGTH);
            return VERSION + ":" + id + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM is not available", e);
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    char[] decrypt(String value, String context) throws DecryptionException {
        Matcher matcher = parse(value);
        if (!id.equals(matcher.group(1))) {
            throw new DecryptionException(
                    "The value was encrypted with the key " + matcher.group(1) + ", but this host has the key " + id);
        }
        byte[] padded = {};
        try {
            byte[] data = Base64.getUrlDecoder().decode(matcher.group(2));
            if (data.length < NONCE_LENGTH + TAG_LENGTH) {
                throw new DecryptionException("The encrypted value is too short");
            }
            padded = cipher(Cipher.DECRYPT_MODE, data, 0, context).doFinal(data, NONCE_LENGTH,
                    data.length - NONCE_LENGTH);
            return unpad(padded);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new DecryptionException("The value is damaged, or it was encrypted for another parameter", e);
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    private Cipher cipher(int mode, byte[] nonce, int offset, String context) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_LENGTH * 8, nonce, offset, NONCE_LENGTH));
        cipher.updateAAD((VERSION + ":" + id + ":" + context).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }

    private static byte[] pad(char[] plaintext) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(plaintext));
        int length = encoded.remaining();
        byte[] padded = new byte[(length / PADDED_BLOCK + 1) * PADDED_BLOCK];
        encoded.get(padded, 0, length);
        padded[length] = PADDING_START;
        Arrays.fill(encoded.array(), (byte) 0);
        return padded;
    }

    private static char[] unpad(byte[] padded) throws DecryptionException {
        int end = padded.length - 1;
        while (end >= 0 && padded[end] == 0) {
            end--;
        }
        if (end < 0 || padded[end] != PADDING_START) {
            throw new DecryptionException("The encrypted value has no valid padding");
        }
        try {
            CharBuffer decoded = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(padded, 0, end));
            char[] plaintext = new char[decoded.remaining()];
            decoded.get(plaintext);
            Arrays.fill(decoded.array(), '\0');
            return plaintext;
        } catch (CharacterCodingException e) {
            throw new DecryptionException("The encrypted value is not text", e);
        }
    }

    /**
     * Returns the key in Base32 with a checksum, in groups of four characters, for a person to write down.
     */
    String toRecoveryKey() {
        byte[] data = Arrays.copyOf(key, KEY_LENGTH + CHECKSUM_LENGTH);
        System.arraycopy(checksum(key), 0, data, KEY_LENGTH, CHECKSUM_LENGTH);
        StringBuilder text = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        int count = 0;
        for (byte b : data) {
            buffer = (buffer << 8 | b & 0xff) & 0xfff;
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                if (count > 0 && count % RECOVERY_GROUP == 0) {
                    text.append('-');
                }
                text.append(BASE32.charAt(buffer >> bits & 0x1f));
                count++;
            }
        }
        Arrays.fill(data, (byte) 0);
        return text.toString();
    }

    /**
     * Reads a recovery key. Spaces, hyphens and lowercase letters are accepted.
     *
     * @throws IllegalArgumentException if the text is not a recovery key of this add-on. The message does not contain
     *             the text.
     */
    static LocalKey fromRecoveryKey(String text) {
        byte[] data = new byte[KEY_LENGTH + CHECKSUM_LENGTH];
        int buffer = 0;
        int bits = 0;
        int count = 0;
        int position = 0;
        for (char c : text.toCharArray()) {
            if (c == '-' || Character.isWhitespace(c)) {
                continue;
            }
            int digit = BASE32.indexOf(Character.toUpperCase(c));
            if (digit < 0 || ++count > RECOVERY_LENGTH) {
                throw new IllegalArgumentException("This is not a recovery key. It has " + RECOVERY_LENGTH
                        + " characters, only letters and the digits 2 to 7");
            }
            buffer = (buffer << 5 | digit) & 0xfff;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                data[position++] = (byte) (buffer >> bits);
            }
        }
        byte[] key = Arrays.copyOf(data, KEY_LENGTH);
        try {
            if (count != RECOVERY_LENGTH || !MessageDigest.isEqual(checksum(key),
                    Arrays.copyOfRange(data, KEY_LENGTH, KEY_LENGTH + CHECKSUM_LENGTH))) {
                throw new IllegalArgumentException("The recovery key has a typing error, or a part is missing");
            }
            return new LocalKey(key);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(data, (byte) 0);
        }
    }

    private static byte[] checksum(byte[] key) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(key), CHECKSUM_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
