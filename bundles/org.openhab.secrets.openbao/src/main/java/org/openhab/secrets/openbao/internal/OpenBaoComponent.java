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

import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.io.net.http.HttpClientFactory;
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
 * restarts it, and the new registration tells core to resolve waiting references again.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(configurationPid = OpenBaoProvider.CONFIGURATION_PID, configurationPolicy = ConfigurationPolicy.OPTIONAL)
public class OpenBaoComponent {

    private static final String[] SERVICES = { SecretProvider.class.getName(), EncryptionProvider.class.getName() };

    private final OpenBaoProvider provider;
    private final ServiceRegistration<?> registration;
    private final ServiceRegistration<?> console;

    @Activate
    public OpenBaoComponent(BundleContext bundleContext, @Reference PlatformSecureStorage storage,
            @Reference HttpClientFactory httpClientFactory, @Reference ConfigurationAdmin configurationAdmin,
            Map<String, Object> properties) {
        this(bundleContext, new OpenBaoProvider(storage, httpClientFactory, configurationAdmin, properties));
    }

    OpenBaoComponent(BundleContext bundleContext, OpenBaoProvider provider) {
        this.provider = provider;
        ServiceRegistration<?> registered = null;
        try {
            registered = bundleContext.registerService(SERVICES, provider, null);
            console = bundleContext.registerService(ConsoleCommandExtension.class.getName(),
                    new OpenBaoConsoleCommand(provider), null);
        } catch (RuntimeException e) {
            if (registered != null) {
                unregister(registered);
            }
            provider.deactivate();
            throw e;
        }
        registration = registered;
    }

    @Deactivate
    public void deactivate() {
        unregister(console);
        unregister(registration);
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
