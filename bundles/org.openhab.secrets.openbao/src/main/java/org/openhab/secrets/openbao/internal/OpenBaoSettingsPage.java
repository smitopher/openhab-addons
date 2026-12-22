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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.config.core.ConfigurableService;
import org.osgi.framework.Constants;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;

/**
 * Tells openHAB that the add-on has settings, so that the Main UI can show them also when the add-on does not come from
 * the add-on store.
 * <p>
 * This is not part of {@link OpenBaoComponent}, because a declared service has its settings as service properties,
 * which every client of the service registry can read. With the policy {@link ConfigurationPolicy#IGNORE}, this service
 * has no settings.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = OpenBaoSettingsPage.class, configurationPolicy = ConfigurationPolicy.IGNORE, property = Constants.SERVICE_PID
        + "=" + OpenBaoProvider.CONFIGURATION_PID)
@ConfigurableService(category = "secrets", label = "OpenBao Secrets", description_uri = "secrets:openbao")
public class OpenBaoSettingsPage {
}
