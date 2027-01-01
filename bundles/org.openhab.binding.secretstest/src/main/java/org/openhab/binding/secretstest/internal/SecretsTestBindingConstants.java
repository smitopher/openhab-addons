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
package org.openhab.binding.secretstest.internal;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.thing.ThingTypeUID;

/**
 * The constants of the binding.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretsTestBindingConstants {

    public static final String BINDING_ID = "secretstest";

    public static final ThingTypeUID THING_TYPE_CHECK = new ThingTypeUID(BINDING_ID, "check");

    public static final String CHANNEL_FINGERPRINT = "fingerprint";
    public static final String CHANNEL_CHANNEL_CHECK = "channelCheck";
    public static final String CHANNEL_SAVE = "save";

    public static final String PARAMETER_LAST_SAVED = "lastSaved";
}
