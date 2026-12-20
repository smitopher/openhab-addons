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
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.Dictionary;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.io.net.http.HttpClientFactory;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretProvider;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.cm.ConfigurationAdmin;

/**
 * Tests {@link OpenBaoComponent}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class OpenBaoComponentTest {

    private @Mock @NonNullByDefault({}) BundleContext bundleContext;
    private @Mock @NonNullByDefault({}) PlatformSecureStorage storage;
    private @Mock @NonNullByDefault({}) HttpClientFactory httpClientFactory;
    private @Mock @NonNullByDefault({}) ConfigurationAdmin configurationAdmin;
    private @Mock @NonNullByDefault({}) ServiceRegistration<Object> registration;
    private @Mock @NonNullByDefault({}) ServiceRegistration<Object> consoleRegistration;

    @Test
    @SuppressWarnings("unchecked")
    void providerIsRegisteredWithoutTheSettings() {
        when(httpClientFactory.createHttpClient(anyString(), any())).thenAnswer(invocation -> new HttpClient());
        doReturn(registration).when(bundleContext).registerService(any(String[].class), any(), any());
        doReturn(consoleRegistration).when(bundleContext).registerService(eq(ConsoleCommandExtension.class.getName()),
                any(OpenBaoConsoleCommand.class), any());

        OpenBaoComponent component = new OpenBaoComponent(bundleContext, storage, httpClientFactory, configurationAdmin,
                Map.of("url", "http://127.0.0.1:1", "roleId", "role", "wrappingToken", "s.wrapping-token"));

        ArgumentCaptor<String[]> services = ArgumentCaptor.forClass(String[].class);
        ArgumentCaptor<@Nullable Dictionary<String, ?>> properties = ArgumentCaptor.forClass(Dictionary.class);
        ArgumentCaptor<Object> service = ArgumentCaptor.forClass(Object.class);
        verify(bundleContext).registerService(services.capture(), service.capture(), properties.capture());
        assertEquals(List.of(SecretProvider.class.getName(), EncryptionProvider.class.getName()),
                List.of(services.getValue()));
        assertInstanceOf(OpenBaoProvider.class, service.getValue());
        Dictionary<String, ?> registered = properties.getValue();
        assertTrue(registered == null || registered.isEmpty(), "the settings must not become service properties");

        component.deactivate();
        verify(registration).unregister();
        verify(consoleRegistration).unregister();
        assertThrows(Exception.class, () -> ((SecretProvider) service.getValue()).get("router"));
    }
}
