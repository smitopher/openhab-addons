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
package org.openhab.binding.lutron.internal.handler;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.Mockito.*;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.openhab.binding.lutron.internal.protocol.leap.LeapPairing;
import org.openhab.binding.lutron.internal.protocol.leap.LeapPairingFixtures;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.validation.ConfigValidationException;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.ThingHandlerCallback;

/**
 * Tests that the pair action of {@link LeapBridgeHandler} stores the key store and configures the bridge to use it.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LeapBridgePairingTest {
    private final ScheduledExecutorService scheduler = mock(ScheduledExecutorService.class);
    private final Bridge bridge = mock(Bridge.class);
    private final ThingHandlerCallback callback = mock(ThingHandlerCallback.class);
    private final Configuration configuration = new Configuration(new HashMap<>(Map.of("ipAddress", "127.0.0.1")));
    private final AtomicReference<ThingStatusInfo> status = new AtomicReference<>(
            new ThingStatusInfo(ThingStatus.UNKNOWN, ThingStatusDetail.NONE, null));
    private final CountDownLatch pressButton = new CountDownLatch(1);
    private @TempDir @NonNullByDefault({}) Path directory;

    private final LeapPairing pairing = new LeapPairing(() -> {
        throw new LeapPairing.PairingException("Tests do not load the pairing certificates");
    }) {
        @Override
        public Result pair(String host, int leapPort, Runnable waitingForButton) throws PairingException {
            waitingForButton.run();
            try {
                if (!pressButton.await(10, TimeUnit.SECONDS)) {
                    throw new PairingException("The button on the bridge was not pressed in time");
                }
                return LeapPairingFixtures.testResult();
            } catch (Exception e) {
                throw new PairingException("Test pairing failed", e);
            }
        }
    };

    private final List<Path> askedKeystores = new CopyOnWriteArrayList<>();
    private volatile @Nullable ThingUID keystoreUser;

    private final LeapBridgeHandler handler = new LeapBridgeHandler(bridge, mock(HttpClient.class), (self, file) -> {
        askedKeystores.add(file);
        return keystoreUser;
    }, scheduler) {
        @Override
        LeapPairing createPairing() {
            return pairing;
        }

        @Override
        Path keystorePath() {
            return directory.resolve("lutron").resolve("test.p12");
        }
    };

    @BeforeEach
    void setUp() {
        when(bridge.getUID()).thenReturn(new ThingUID("lutron:leapbridge:test"));
        when(bridge.getConfiguration()).thenReturn(configuration);
        when(bridge.getStatusInfo()).thenAnswer(invocation -> status.get());
        when(bridge.getStatus()).thenAnswer(invocation -> status.get().getStatus());
        doAnswer(invocation -> {
            status.set(invocation.getArgument(1));
            return null;
        }).when(callback).statusUpdated(any(), any());
        handler.setCallback(callback);
    }

    @AfterEach
    void tearDown() {
        handler.dispose();
    }

    @Test
    void unpairedBridgeAsksForPairing() {
        handler.initialize();

        assertEquals(ThingStatusDetail.CONFIGURATION_ERROR, status.get().getStatusDetail());
        assertEquals("@text/offline.config-error-not-paired", status.get().getDescription());
    }

    @Test
    void pairingStoresTheKeyStoreAndConfiguresIt() throws Exception {
        handler.initialize();

        assertTrue(handler.startPairing().startsWith("Pairing started"));
        assertTrue(handler.startPairing().startsWith("Pairing is already running"));
        verify(callback, timeout(5_000)).statusUpdated(any(),
                argThat(info -> "@text/offline.pairing-press-button".equals(info.getDescription())));
        // Children must not come online while the bridge waits for the button
        assertEquals(ThingStatus.OFFLINE, status.get().getStatus());
        pressButton.countDown();

        verify(callback, timeout(10_000)).thingUpdated(bridge);
        // Core rejects an update that lacks a required parameter, such as the address
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> validated = ArgumentCaptor.forClass(Map.class);
        verify(callback, atLeastOnce()).validateConfigurationParameters(eq(bridge), validated.capture());
        validated.getAllValues().forEach(parameters -> assertEquals("127.0.0.1", parameters.get("ipAddress")));
        Path file = directory.resolve("lutron").resolve("test.p12");
        assertEquals(file.toString(), configuration.get("keystore"));
        assertEquals(Boolean.TRUE, configuration.get("certValidate"));
        String password = (String) configuration.get("keystorePassword");
        assertNotNull(password);
        assertTrue(password.length() >= 24);
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            keyStore.load(in, password.toCharArray());
        }
        assertTrue(keyStore.isKeyEntry(LeapPairing.KEY_ALIAS));
        assertTrue(keyStore.isCertificateEntry(LeapPairing.CA_ALIAS));
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(file));
        try (Stream<Path> files = Files.list(file.getParent())) {
            assertEquals(List.of(file), files.toList());
        }
    }

    @Test
    void configuredKeyStoreIsReplacedInPlace() throws Exception {
        // A Thing from a .things file names its key store and password, because a changed configuration is lost
        Path file = directory.resolve("configured.p12");
        configuration.put("keystore", file.toString());
        configuration.put("keystorePassword", "chosen-password");
        configuration.put("certValidate", true);

        pair();

        // The bridge loads the new key store and connects, without a configuration change
        verify(callback, timeout(10_000)).statusUpdated(any(),
                argThat(info -> "Connecting".equals(info.getDescription())));
        verify(callback, never()).thingUpdated(any());
        assertEquals(file.toString(), configuration.get("keystore"));
        assertEquals("chosen-password", configuration.get("keystorePassword"));
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            keyStore.load(in, "chosen-password".toCharArray());
        }
        assertTrue(keyStore.isKeyEntry(LeapPairing.KEY_ALIAS));
    }

    @Test
    void failedConfigurationUpdateKeepsTheOldKeyStore() throws Exception {
        Path file = directory.resolve("lutron").resolve("test.p12");
        Files.createDirectories(file.getParent());
        Files.writeString(file, "old key store");
        doThrow(mock(ConfigValidationException.class)).when(callback).validateConfigurationParameters(any(Thing.class),
                anyMap());

        pair();

        verify(callback, timeout(10_000)).statusUpdated(any(),
                argThat(info -> String.valueOf(info.getDescription()).startsWith("Pairing failed")));
        assertEquals("old key store", Files.readString(file));
        try (Stream<Path> files = Files.list(file.getParent())) {
            assertEquals(List.of(file), files.toList());
        }
    }

    private void pair() {
        handler.initialize();
        assertTrue(handler.startPairing().startsWith("Pairing started"));
        verify(callback, timeout(5_000)).statusUpdated(any(),
                argThat(info -> "@text/offline.pairing-press-button".equals(info.getDescription())));
        pressButton.countDown();
    }

    @Test
    void disposeStopsThePairing() throws Exception {
        handler.initialize();
        handler.startPairing();
        verify(callback, timeout(5_000)).statusUpdated(any(),
                argThat(info -> "@text/offline.pairing-press-button".equals(info.getDescription())));

        handler.dispose();
        pressButton.countDown();

        verify(callback, after(1_000).never()).thingUpdated(any());
        assertFalse(Files.exists(directory.resolve("lutron").resolve("test.p12")));
    }

    @Test
    void pairingRefusesTheKeyStoreFileOfAnotherBridge() throws Exception {
        keystoreUser = new ThingUID("lutron:leapbridge:other");
        handler.initialize();

        String result = handler.startPairing();

        assertTrue(result.contains("lutron:leapbridge:other"), result);
        assertEquals(List.of(handler.keystorePath().toAbsolutePath().normalize()), askedKeystores);
        // No pairing is running, so the next attempt is refused again
        assertEquals(result, handler.startPairing());
        verify(callback, never()).statusUpdated(any(),
                argThat(info -> "@text/offline.pairing-press-button".equals(info.getDescription())));
        assertFalse(Files.exists(handler.keystorePath()));
    }

    @Test
    void pairingChecksTheConfiguredKeyStoreFile() throws Exception {
        configuration.put("keystore", directory.resolve("other").resolve("..").resolve("shared.p12").toString());
        configuration.put("keystorePassword", "test-password");
        handler.initialize();

        assertTrue(handler.startPairing().startsWith("Pairing started"));

        assertEquals(List.of(directory.resolve("shared.p12").toAbsolutePath()), askedKeystores);
    }

    @Test
    void keystoreFileOfAThingIsTheConfiguredOrTheDefaultFile() {
        Thing configured = mock(Thing.class);
        when(configured.getUID()).thenReturn(new ThingUID("lutron:leapbridge:configured"));
        when(configured.getConfiguration()).thenReturn(new Configuration(
                Map.of("keystore", " " + directory.resolve("a").resolve("..").resolve("b.p12") + " ")));
        assertEquals(directory.resolve("b.p12").toAbsolutePath(), LeapBridgeHandler.keystoreFile(configured));

        Thing unpaired = mock(Thing.class);
        when(unpaired.getUID()).thenReturn(new ThingUID("lutron:leapbridge:unpaired"));
        when(unpaired.getConfiguration()).thenReturn(new Configuration());
        Path file = LeapBridgeHandler.keystoreFile(unpaired);
        assertTrue(file.isAbsolute());
        assertTrue(file.endsWith(Path.of("lutron", "lutron_leapbridge_unpaired.p12")), file.toString());
    }

    @Test
    void pairingNeedsAnAddress() {
        configuration.remove("ipAddress");

        assertTrue(handler.startPairing().startsWith("Set the IP address"));
    }
}
