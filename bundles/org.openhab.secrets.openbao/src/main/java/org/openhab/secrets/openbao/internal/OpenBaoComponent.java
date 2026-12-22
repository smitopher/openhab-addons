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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.io.net.http.HttpClientFactory;
import org.openhab.core.secrets.EncryptionKeyManager;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretProvider;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.cm.ConfigurationAdmin;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Creates the {@link OpenBaoProvider} from the add-on settings and registers it as a {@link SecretProvider} and an
 * {@link EncryptionProvider}.
 * <p>
 * The component registers the provider itself instead of declaring it as its service, because Declarative Services
 * copies the component properties into the service properties. The settings include the wrapping token, and every
 * client of the service registry, such as the Karaf console, can read service properties.
 * <p>
 * The component does not start without a platform backend. It starts without a configuration, so the add-on runs in
 * embedded mode, its default, as soon as it is installed. It has no modified method on purpose: a configuration change
 * restarts it, and the new registration tells core to resolve waiting references again. For the same reason, the
 * component registers the provider again when the embedded server becomes ready. Otherwise the Things that wait for a
 * secret would stay offline until core tries again, which can take minutes.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(configurationPid = OpenBaoProvider.CONFIGURATION_PID, configurationPolicy = ConfigurationPolicy.OPTIONAL)
public class OpenBaoComponent {

    private static final String[] SERVICES = { SecretProvider.class.getName(), EncryptionProvider.class.getName() };

    private final Logger logger = LoggerFactory.getLogger(OpenBaoComponent.class);

    private final BundleContext bundleContext;
    private final OpenBaoProvider provider;
    private final ServiceRegistration<?> console;
    private final @Nullable ServiceRegistration<?> keyManager;

    // guarded by this. The service registry is never called with the lock, because it calls other components.
    private @Nullable ServiceRegistration<?> registration;
    private boolean readyBeforeRegistration;
    private boolean stopped;

    @Activate
    public OpenBaoComponent(BundleContext bundleContext, @Reference PlatformSecureStorage storage,
            @Reference HttpClientFactory httpClientFactory, @Reference ConfigurationAdmin configurationAdmin,
            Map<String, Object> properties) {
        this(bundleContext, new OpenBaoProvider(storage, httpClientFactory, configurationAdmin, properties));
    }

    OpenBaoComponent(BundleContext bundleContext, OpenBaoProvider provider) {
        this.bundleContext = bundleContext;
        this.provider = provider;
        List<ServiceRegistration<?>> registrations = new ArrayList<>();
        ServiceRegistration<?> manager = null;
        ServiceRegistration<?> registered;
        try {
            // before the provider, so that whoever sees the provider also sees whether it runs its own server
            if (provider.isEmbedded()) {
                manager = bundleContext.registerService(EncryptionKeyManager.class.getName(),
                        new EmbeddedKeyManager(provider), null);
                registrations.add(manager);
            }
            provider.setReadyListener(this::registerAgain);
            registered = bundleContext.registerService(SERVICES, provider, null);
            registrations.add(registered);
            console = bundleContext.registerService(ConsoleCommandExtension.class.getName(),
                    new OpenBaoConsoleCommand(provider), null);
        } catch (RuntimeException e) {
            registrations.forEach(OpenBaoComponent::unregister);
            provider.deactivate();
            throw e;
        }
        keyManager = manager;
        boolean again;
        synchronized (this) {
            registration = registered;
            again = readyBeforeRegistration;
        }
        if (again) {
            registerAgain();
        }
    }

    private void registerAgain() {
        ServiceRegistration<?> previous;
        synchronized (this) {
            previous = registration;
            if (previous == null) {
                readyBeforeRegistration = true;
                return;
            }
            if (stopped) {
                return;
            }
        }
        unregister(previous);
        ServiceRegistration<?> next;
        try {
            next = bundleContext.registerService(SERVICES, provider, null);
        } catch (IllegalStateException e) {
            logger.debug("The provider is not registered again, because the bundle is stopping");
            return;
        }
        synchronized (this) {
            if (!stopped) {
                registration = next;
                return;
            }
        }
        unregister(next);
    }

    @Deactivate
    public void deactivate() {
        ServiceRegistration<?> current;
        synchronized (this) {
            stopped = true;
            current = registration;
        }
        unregister(console);
        ServiceRegistration<?> manager = keyManager;
        if (manager != null) {
            unregister(manager);
        }
        if (current != null) {
            unregister(current);
        }
        provider.deactivate();
    }

    private static void unregister(ServiceRegistration<?> registration) {
        try {
            registration.unregister();
        } catch (IllegalStateException e) {
            // already unregistered, because the bundle is stopping
        }
    }
}
