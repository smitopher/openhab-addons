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
package org.openhab.binding.lutron.internal.protocol.leap;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.http.HttpStatus;
import org.openhab.binding.lutron.internal.protocol.leap.LeapPairing.PairingException;

/**
 * The Lutron pairing certificates that the bridge requires before it signs a certificate request.
 * <p>
 * openHAB does not ship them. The binding reads them from pylutron-caseta's {@code assets.py}, which it downloads
 * from {@link #SOURCE_URL} during pairing or reads from a local copy. Each item must match the SHA-256 fingerprint
 * pinned here, so a changed or tampered file cannot be used.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class LeapPairingCertificates {
    /** pylutron-caseta's assets.py at a release tag, which does not change */
    public static final String SOURCE_URL = "https://raw.githubusercontent.com/gurumitts/pylutron-caseta/v0.30.1/src/pylutron_caseta/assets.py";

    static final String LAP_CA = "LAP_CA_PEM";
    static final String LAP_CERT = "LAP_CERT_PEM";
    static final String LAP_KEY = "LAP_KEY_PEM";
    static final String LUTRON_ROOT_CA = "LUTRON_ROOT_CA_PEM";

    // SHA-256 of the DER encoding of each item in pylutron-caseta 0.30.1
    static final Map<String, String> PINNED_FINGERPRINTS = Map.of( //
            LAP_CA, "38c7e946f4aca083e067b12e632dcaa1470b61c095a91cc2030c41e23c565548", //
            LAP_CERT, "225ea84983576cb77035d782b787889d0b78609e2a7abfe555168922123818d6", //
            LAP_KEY, "9f5aacd55e02222d9f0fbf7b476124cbf5eee9f095a5cc8d70deccae4e36e249", //
            LUTRON_ROOT_CA, "dc16e47fb2860876cb7ef05f52fe95fba50ea823b2853cd86243905e16fc1b8c");

    // DER encodings that turn a PKCS#1 RSA key into a PKCS#8 key
    private static final byte[] RSA_ALGORITHM = { 0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86,
            (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
    private static final byte[] VERSION_0 = { 0x02, 0x01, 0x00 };

    private final X509Certificate lapCa;
    private final X509Certificate lapCertificate;
    private final PrivateKey lapKey;
    private final X509Certificate lutronRootCa;

    private LeapPairingCertificates(X509Certificate lapCa, X509Certificate lapCertificate, PrivateKey lapKey,
            X509Certificate lutronRootCa) {
        this.lapCa = lapCa;
        this.lapCertificate = lapCertificate;
        this.lapKey = lapKey;
        this.lutronRootCa = lutronRootCa;
    }

    private static final Duration DOWNLOAD_TIMEOUT = Duration.ofSeconds(30);

    /**
     * Downloads pylutron-caseta's {@code assets.py} from {@link #SOURCE_URL} and reads the certificates from it.
     */
    public static LeapPairingCertificates download(HttpClient httpClient) throws PairingException {
        try {
            ContentResponse response = httpClient.newRequest(SOURCE_URL)
                    .timeout(DOWNLOAD_TIMEOUT.toSeconds(), TimeUnit.SECONDS).send();
            if (response.getStatus() != HttpStatus.OK_200) {
                throw new PairingException("Downloading the pairing certificates from " + SOURCE_URL
                        + " failed with HTTP status " + response.getStatus());
            }
            return fromAssets(response.getContentAsString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PairingException("Downloading the pairing certificates was interrupted", e);
        } catch (TimeoutException | ExecutionException e) {
            throw new PairingException("Unable to download the pairing certificates from " + SOURCE_URL, e);
        }
    }

    /**
     * Reads the certificates from a local copy of pylutron-caseta's {@code assets.py}.
     */
    public static LeapPairingCertificates read(Path file) throws PairingException {
        try {
            return fromAssets(Files.readString(file, StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new PairingException("Unable to read the pairing certificates from " + file, e);
        }
    }

    /**
     * Reads the certificates from the text of pylutron-caseta's {@code assets.py}.
     *
     * @throws PairingException if an item is missing or does not match its pinned fingerprint
     */
    public static LeapPairingCertificates fromAssets(String assets) throws PairingException {
        return fromAssets(assets, PINNED_FINGERPRINTS);
    }

    static LeapPairingCertificates fromAssets(String assets, Map<String, String> fingerprints) throws PairingException {
        try {
            return new LeapPairingCertificates(certificate(assets, LAP_CA, fingerprints),
                    certificate(assets, LAP_CERT, fingerprints), pkcs1Key(der(assets, LAP_KEY, fingerprints)),
                    certificate(assets, LUTRON_ROOT_CA, fingerprints));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new PairingException("The pairing certificates are unreadable", e);
        }
    }

    X509Certificate lapCa() {
        return lapCa;
    }

    X509Certificate lapCertificate() {
        return lapCertificate;
    }

    PrivateKey lapKey() {
        return lapKey;
    }

    X509Certificate lutronRootCa() {
        return lutronRootCa;
    }

    private static X509Certificate certificate(String assets, String name, Map<String, String> fingerprints)
            throws PairingException, GeneralSecurityException {
        return parseCertificate(der(assets, name, fingerprints));
    }

    private static byte[] der(String assets, String name, Map<String, String> fingerprints)
            throws PairingException, GeneralSecurityException {
        Matcher matcher = Pattern.compile(name + "\\s*=\\s*\"\"\"(.*?)\"\"\"", Pattern.DOTALL).matcher(assets);
        if (!matcher.find()) {
            throw new PairingException("The pairing certificates do not contain " + name);
        }
        byte[] der = fromPem(matcher.group(1));
        String fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        if (!fingerprint.equals(fingerprints.get(name))) {
            throw new PairingException(name + " does not match the pinned fingerprint");
        }
        return der;
    }

    static X509Certificate parseCertificate(byte[] der) throws CertificateException {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    static X509Certificate parseCertificate(String pem) throws CertificateException {
        return parseCertificate(pem.getBytes(StandardCharsets.US_ASCII));
    }

    // pylutron-caseta stores the key as PKCS#1, and a PKCS#8 key is that key with the RSA algorithm in front of it
    private static PrivateKey pkcs1Key(byte[] pkcs1) throws GeneralSecurityException {
        byte[] octetString = LeapPairing.tlv(0x04, pkcs1);
        byte[] content = new byte[VERSION_0.length + RSA_ALGORITHM.length + octetString.length];
        System.arraycopy(VERSION_0, 0, content, 0, VERSION_0.length);
        System.arraycopy(RSA_ALGORITHM, 0, content, VERSION_0.length, RSA_ALGORITHM.length);
        System.arraycopy(octetString, 0, content, VERSION_0.length + RSA_ALGORITHM.length, octetString.length);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(LeapPairing.tlv(0x30, content)));
    }

    private static byte[] fromPem(String pem) {
        String base64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }
}
