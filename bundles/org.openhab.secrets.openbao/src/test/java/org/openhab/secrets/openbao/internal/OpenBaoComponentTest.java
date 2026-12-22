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
import java.util.concurrent.atomic.AtomicReference;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.io.net.http.HttpClientFactory;
import org.openhab.core.secrets.EncryptionKeyManager;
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

    @Test
    void onlyTheEmbeddedServerHasAKeyManager() {
        for (boolean embedded : new boolean[] { true, false }) {
            BundleContext context = mock(BundleContext.class);
            OpenBaoProvider provider = mock(OpenBaoProvider.class);
            when(provider.isEmbedded()).thenReturn(embedded);
            ServiceRegistration<?> keyManager = mock(ServiceRegistration.class);
            doReturn(registration).when(context).registerService(any(String[].class), any(), any());
            doReturn(consoleRegistration).when(context).registerService(eq(ConsoleCommandExtension.class.getName()),
                    any(), any());
            doReturn(keyManager).when(context).registerService(eq(EncryptionKeyManager.class.getName()),
                    any(EmbeddedKeyManager.class), any());

            new OpenBaoComponent(context, provider).deactivate();

            verify(context, times(embedded ? 1 : 0)).registerService(eq(EncryptionKeyManager.class.getName()), any(),
                    any());
            verify(keyManager, times(embedded ? 1 : 0)).unregister();
            if (embedded) {
                InOrder order = inOrder(context);
                order.verify(context).registerService(eq(EncryptionKeyManager.class.getName()), any(), any());
                order.verify(context).registerService(any(String[].class), any(), any());
            }
        }
    }

    @Test
    void nothingStaysRegisteredWhenTheRegistrationFails() {
        OpenBaoProvider provider = mock(OpenBaoProvider.class);
        when(provider.isEmbedded()).thenReturn(true);
        doReturn(registration).when(bundleContext).registerService(any(String[].class), any(), any());
        ServiceRegistration<?> keyManager = mock(ServiceRegistration.class);
        doReturn(keyManager).when(bundleContext).registerService(eq(EncryptionKeyManager.class.getName()), any(),
                any());
        doThrow(new IllegalStateException("stopping")).when(bundleContext)
                .registerService(eq(ConsoleCommandExtension.class.getName()), any(), any());

        assertThrows(IllegalStateException.class, () -> new OpenBaoComponent(bundleContext, provider));

        verify(registration).unregister();
        verify(keyManager).unregister();
        verify(provider).deactivate();
    }

    @Test
    void providerIsRegisteredAgainWhenItBecomesReady() {
        OpenBaoProvider provider = mock(OpenBaoProvider.class);
        ServiceRegistration<?> second = mock(ServiceRegistration.class);
        doReturn(registration, second).when(bundleContext).registerService(any(String[].class), any(), any());
        doReturn(consoleRegistration).when(bundleContext).registerService(anyString(), any(), any());

        OpenBaoComponent component = new OpenBaoComponent(bundleContext, provider);
        ArgumentCaptor<Runnable> ready = ArgumentCaptor.forClass(Runnable.class);
        verify(provider).setReadyListener(ready.capture());
        ready.getValue().run();

        InOrder order = inOrder(bundleContext, registration);
        order.verify(bundleContext).registerService(any(String[].class), same(provider), isNull());
        order.verify(registration).unregister();
        order.verify(bundleContext).registerService(any(String[].class), same(provider), isNull());

        component.deactivate();
        verify(second).unregister();
        ready.getValue().run();
        verify(bundleContext, times(2)).registerService(any(String[].class), any(), any());
    }

    @Test
    void providerThatBecomesReadyDuringTheRegistrationIsRegisteredAgain() {
        OpenBaoProvider provider = mock(OpenBaoProvider.class);
        AtomicReference<@Nullable Runnable> ready = new AtomicReference<>();
        doAnswer(invocation -> {
            ready.set(invocation.getArgument(0));
            return null;
        }).when(provider).setReadyListener(any());
        doAnswer(invocation -> {
            Runnable listener = ready.getAndSet(null);
            if (listener != null) {
                listener.run();
            }
            return registration;
        }).when(bundleContext).registerService(any(String[].class), any(), any());
        doReturn(consoleRegistration).when(bundleContext).registerService(anyString(), any(), any());

        new OpenBaoComponent(bundleContext, provider);

        verify(bundleContext, times(2)).registerService(any(String[].class), same(provider), isNull());
        verify(registration).unregister();
    }

    @Test
    void providerIsNotLeftRegisteredWhenTheComponentStopsMeanwhile() {
        OpenBaoProvider provider = mock(OpenBaoProvider.class);
        ServiceRegistration<?> second = mock(ServiceRegistration.class);
        AtomicReference<@Nullable OpenBaoComponent> component = new AtomicReference<>();
        doAnswer(invocation -> {
            OpenBaoComponent running = component.get();
            if (running == null) {
                return registration;
            }
            running.deactivate();
            return second;
        }).when(bundleContext).registerService(any(String[].class), any(), any());
        doReturn(consoleRegistration).when(bundleContext).registerService(anyString(), any(), any());

        component.set(new OpenBaoComponent(bundleContext, provider));
        ArgumentCaptor<Runnable> ready = ArgumentCaptor.forClass(Runnable.class);
        verify(provider).setReadyListener(ready.capture());
        ready.getValue().run();

        verify(second).unregister();
        verify(provider).deactivate();
    }
}
