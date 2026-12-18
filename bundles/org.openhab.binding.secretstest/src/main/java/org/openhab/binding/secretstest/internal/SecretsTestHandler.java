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

import static org.openhab.binding.secretstest.internal.SecretsTestBindingConstants.*;

import java.time.Instant;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.binding.secretstest.internal.SecretCheck.Result;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.validation.ConfigValidationException;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.library.types.StringType;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.binding.BaseThingHandler;
import org.openhab.core.types.Command;
import org.openhab.core.types.RefreshType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Checks the resolved secret of a Thing and of its channel configuration. It never logs or shows the secret.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretsTestHandler extends BaseThingHandler {

    static final String UNRESOLVED = "unresolved";

    private final Logger logger = LoggerFactory.getLogger(SecretsTestHandler.class);

    public SecretsTestHandler(Thing thing) {
        super(thing);
    }

    @Override
    public void initialize() {
        SecretsTestConfiguration config = getConfigAs(SecretsTestConfiguration.class);
        SecretCheck check = SecretCheck.of(config.secret, config.expectedSha256);
        logger.debug("Thing '{}': result {}", getThing().getUID(), check.result());
        if (check.result() == Result.MISMATCH) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "The resolved secret does not match expectedSha256");
        } else {
            updateStatus(ThingStatus.ONLINE);
        }
        updateState(CHANNEL_FINGERPRINT, new StringType(check.fingerprint()));
        updateChannelCheck();
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
        switch (channelUID.getId()) {
            case CHANNEL_FINGERPRINT -> {
                if (command instanceof RefreshType) {
                    SecretsTestConfiguration config = getConfigAs(SecretsTestConfiguration.class);
                    updateState(channelUID, new StringType(SecretCheck.of(config.secret, null).fingerprint()));
                }
            }
            case CHANNEL_CHANNEL_CHECK -> {
                if (command instanceof RefreshType) {
                    updateChannelCheck();
                }
            }
            case CHANNEL_SAVE -> {
                if (command == OnOffType.ON) {
                    save();
                }
            }
            default -> {
            }
        }
    }

    private void updateChannelCheck() {
        ChannelUID channelUID = new ChannelUID(getThing().getUID(), CHANNEL_CHANNEL_CHECK);
        if (getThing().getChannel(channelUID) == null) {
            return;
        }
        SecretsTestConfiguration config;
        try {
            config = getChannelConfigAs(channelUID, SecretsTestConfiguration.class);
        } catch (IllegalArgumentException | ConfigValidationException e) {
            // the message names the reference and the reason, never the value
            logger.debug("Thing '{}': the channel configuration does not resolve: {}", getThing().getUID(),
                    e.getMessage());
            updateState(channelUID, new StringType(UNRESOLVED));
            return;
        }
        if (config.secret.isEmpty()) {
            return;
        }
        updateState(channelUID, new StringType(SecretCheck.of(config.secret, config.expectedSha256).describe()));
    }

    /**
     * Writes the configuration back as a binding does that changes one setting of its resolved configuration. The
     * configuration holds the resolved secret, so the framework must turn it back into the reference before it stores
     * the Thing. {@link #editConfiguration()} would return the references and test nothing.
     */
    private void save() {
        Configuration configuration = getConfig();
        configuration.put(PARAMETER_LAST_SAVED, Instant.now().toString());
        updateConfiguration(configuration);
        updateState(CHANNEL_SAVE, OnOffType.OFF);
    }
}
