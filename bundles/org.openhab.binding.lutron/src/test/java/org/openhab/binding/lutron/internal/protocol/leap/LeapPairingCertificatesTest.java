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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Request;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Answers;
import org.openhab.binding.lutron.internal.protocol.leap.LeapPairing.PairingException;

/**
 * Tests that {@link LeapPairingCertificates} reads pylutron-caseta's assets.py and accepts only the pinned items.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LeapPairingCertificatesTest {
    private @TempDir @NonNullByDefault({}) Path directory;

    @Test
    void readsTheKeyAndCertificates() throws Exception {
        LeapPairingCertificates certificates = LeapPairingFixtures.testCertificates();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(certificates.lapKey());
        signer.update(new byte[] { 1, 2, 3 });
        byte[] signed = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(certificates.lapCertificate().getPublicKey());
        verifier.update(new byte[] { 1, 2, 3 });
        assertTrue(verifier.verify(signed));
        certificates.lapCertificate().verify(certificates.lapCa().getPublicKey());
        assertEquals("CN=Test Lutron Root CA", certificates.lutronRootCa().getSubjectX500Principal().getName());
    }

    @Test
    void itemThatDoesNotMatchItsFingerprintIsRefused() throws Exception {
        Map<String, String> fingerprints = new HashMap<>(LeapPairingFixtures.TEST_FINGERPRINTS);
        fingerprints.put(LeapPairingCertificates.LAP_KEY, "0".repeat(64));

        PairingException e = assertThrows(PairingException.class,
                () -> LeapPairingCertificates.fromAssets(LeapPairingFixtures.testAssets(), fingerprints));
        assertTrue(String.valueOf(e.getMessage()).contains("LAP_KEY_PEM"));
    }

    @Test
    void pinnedFingerprintsRefuseTheTestCertificates() {
        assertThrows(PairingException.class,
                () -> LeapPairingCertificates.fromAssets(LeapPairingFixtures.testAssets()));
    }

    @Test
    void missingItemIsRefused() throws Exception {
        String assets = LeapPairingFixtures.testAssets().replace("LUTRON_ROOT_CA_PEM", "OTHER_PEM");

        PairingException e = assertThrows(PairingException.class,
                () -> LeapPairingCertificates.fromAssets(assets, LeapPairingFixtures.TEST_FINGERPRINTS));
        assertTrue(String.valueOf(e.getMessage()).contains("LUTRON_ROOT_CA_PEM"));
    }

    @Test
    void readsALocalCopy() throws Exception {
        Path file = directory.resolve("assets.py");
        Files.writeString(file, LeapPairingFixtures.testAssets(), StandardCharsets.UTF_8);

        // The pinned fingerprints are Lutron's, so the test copy reaches the fingerprint check and fails there
        PairingException e = assertThrows(PairingException.class, () -> LeapPairingCertificates.read(file));
        assertTrue(String.valueOf(e.getMessage()).contains("pinned fingerprint"));
    }

    @Test
    void missingLocalCopyIsRefused() {
        assertThrows(PairingException.class, () -> LeapPairingCertificates.read(directory.resolve("missing.py")));
    }

    @Test
    void downloadsThePinnedRelease() throws Exception {
        HttpClient httpClient = mock(HttpClient.class);
        Request request = mock(Request.class, Answers.RETURNS_SELF);
        ContentResponse response = mock(ContentResponse.class);
        when(httpClient.newRequest(LeapPairingCertificates.SOURCE_URL)).thenReturn(request);
        doReturn(response).when(request).send();
        when(response.getStatus()).thenReturn(200);
        when(response.getContentAsString()).thenReturn(LeapPairingFixtures.testAssets());

        PairingException e = assertThrows(PairingException.class, () -> LeapPairingCertificates.download(httpClient));
        assertTrue(String.valueOf(e.getMessage()).contains("pinned fingerprint"));
        verify(request).timeout(anyLong(), any());
    }

    @Test
    void failedDownloadIsReported() throws Exception {
        HttpClient httpClient = mock(HttpClient.class);
        Request request = mock(Request.class, Answers.RETURNS_SELF);
        when(httpClient.newRequest(anyString())).thenReturn(request);
        doThrow(new TimeoutException("timed out")).when(request).send();

        PairingException e = assertThrows(PairingException.class, () -> LeapPairingCertificates.download(httpClient));
        assertTrue(String.valueOf(e.getMessage()).contains("Unable to download"));
    }
}
