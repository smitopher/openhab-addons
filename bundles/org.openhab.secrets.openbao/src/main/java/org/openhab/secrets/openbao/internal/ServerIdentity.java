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

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.util.ssl.SslContextFactory;

/**
 * The TLS key and certificate of the embedded server. They are new at each start of the add-on, and openHAB trusts only
 * this certificate, so no other program on the port of the server can receive the unseal key or a login.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class ServerIdentity {

    // Some hosts have no clock until the network is up, so the dates do not depend on the time of the start. The key
    // is not on the disk and is gone when the add-on stops.
    private static final Date NOT_BEFORE = Date.from(Instant.parse("1970-01-02T00:00:00Z"));
    private static final Date NOT_AFTER = Date.from(Instant.parse("2099-12-31T00:00:00Z"));

    private final PrivateKey key;
    private final X509Certificate certificate;

    private ServerIdentity(PrivateKey key, X509Certificate certificate) {
        this.key = key;
        this.certificate = certificate;
    }

    /**
     * Creates a new key and a certificate for <code>127.0.0.1</code> and <code>localhost</code>.
     */
    static ServerIdentity create() throws GeneralSecurityException, IOException {
        SecureRandom random = new SecureRandom();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), random);
        KeyPair pair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=openHAB embedded OpenBao");
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, new BigInteger(127, random),
                NOT_BEFORE, NOT_AFTER, name, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName[] { new GeneralName(GeneralName.iPAddress, "127.0.0.1"),
                        new GeneralName(GeneralName.dNSName, "localhost") }));
        try {
            return new ServerIdentity(pair.getPrivate(), new JcaX509CertificateConverter().getCertificate(
                    builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()))));
        } catch (OperatorCreationException e) {
            throw new GeneralSecurityException("Cannot sign the certificate of the embedded server", e);
        }
    }

    X509Certificate certificate() {
        return certificate;
    }

    /**
     * @return the SHA-256 fingerprint of the certificate in the format that browsers show
     */
    String fingerprint() throws GeneralSecurityException {
        return HexFormat.ofDelimiter(":").withUpperCase()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
    }

    /**
     * @return TLS settings of a client that accepts only this certificate
     */
    SslContextFactory.Client clientSslContextFactory() throws GeneralSecurityException, IOException {
        return trustOnly(List.of(certificate));
    }

    /**
     * @return TLS settings of a client that trusts only the certificates and checks the name of the server
     */
    static SslContextFactory.Client trustOnly(Collection<Certificate> certificates)
            throws GeneralSecurityException, IOException {
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        int index = 0;
        for (Certificate trusted : certificates) {
            trustStore.setCertificateEntry("ca" + index++, trusted);
        }
        SslContextFactory.Client factory = new SslContextFactory.Client();
        factory.setTrustStore(trustStore);
        factory.setEndpointIdentificationAlgorithm("HTTPS");
        return factory;
    }

    void writeCertificate(Path file) throws IOException, GeneralSecurityException {
        Files.write(file, pem("CERTIFICATE", certificate.getEncoded()));
    }

    /**
     * Writes the private key for OpenBao, which reads it only from a file. The caller deletes the file as soon as
     * OpenBao has read it.
     *
     * @param file a file in a folder that only the account of openHAB can open. An existing file is replaced.
     */
    void writeKey(Path file) throws IOException {
        byte[] encoded = key.getEncoded();
        byte[] pem = pem("PRIVATE KEY", encoded);
        try {
            Files.deleteIfExists(file);
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                Files.createFile(file,
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            }
            Files.write(file, pem);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(pem, (byte) 0);
        }
    }

    // builds the text in arrays, because a String with the key could not be cleared
    private static byte[] pem(String type, byte[] der) {
        byte[] begin = ("-----BEGIN " + type + "-----\n").getBytes(StandardCharsets.US_ASCII);
        byte[] end = ("\n-----END " + type + "-----\n").getBytes(StandardCharsets.US_ASCII);
        byte[] body = Base64.getMimeEncoder(64, new byte[] { '\n' }).encode(der);
        byte[] result = Arrays.copyOf(begin, begin.length + body.length + end.length);
        System.arraycopy(body, 0, result, begin.length, body.length);
        System.arraycopy(end, 0, result, begin.length + body.length, end.length);
        Arrays.fill(body, (byte) 0);
        return result;
    }
}
