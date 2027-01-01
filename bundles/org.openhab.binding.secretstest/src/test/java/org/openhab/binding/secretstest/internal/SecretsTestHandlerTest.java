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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.openhab.binding.secretstest.internal.SecretsTestBindingConstants.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.library.types.StringType;
import org.openhab.core.thing.Channel;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.ThingHandlerCallback;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.thing.binding.builder.ThingBuilder;

/**
 * Tests {@link SecretsTestHandler} with plain values. The resolution of references is tested in core.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SecretsTestHandlerTest {

    private static final String HASH = "9dca666eb54730714630d1519264a7bf1eeaad00b8f2edc90d3ecbfad928d163";
    private static final ThingUID THING_UID = new ThingUID(THING_TYPE_CHECK, "test");

    private @Mock @NonNullByDefault({}) ThingHandlerCallback callback;

    private SecretsTestHandler handler(Map<String, Object> config, Map<String, Object> channelConfig) {
        Thing thing = ThingBuilder.create(THING_TYPE_CHECK, THING_UID).withConfiguration(new Configuration(config))
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, CHANNEL_FINGERPRINT), "String").build())
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, CHANNEL_CHANNEL_CHECK), "String")
                        .withConfiguration(new Configuration(channelConfig)).build())
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, CHANNEL_SAVE), "Switch").build()).build();
        SecretsTestHandler handler = new SecretsTestHandler(thing);
        handler.setCallback(callback);
        return handler;
    }

    private ThingStatusInfo lastStatus() {
        ArgumentCaptor<ThingStatusInfo> status = ArgumentCaptor.forClass(ThingStatusInfo.class);
        verify(callback).statusUpdated(any(), status.capture());
        return status.getValue();
    }

    @Test
    void matchingSecretGoesOnline() {
        handler(Map.of("secret", "correct-horse", "expectedSha256", HASH), Map.of()).initialize();
        assertEquals(ThingStatus.ONLINE, lastStatus().getStatus());
        verify(callback).stateUpdated(new ChannelUID(THING_UID, CHANNEL_FINGERPRINT),
                new StringType(HASH.substring(0, 8)));
    }

    @Test
    void otherSecretGoesOfflineWithoutShowingIt() {
        handler(Map.of("secret", "wrong-value", "expectedSha256", HASH), Map.of()).initialize();
        ThingStatusInfo status = lastStatus();
        assertEquals(ThingStatus.OFFLINE, status.getStatus());
        assertEquals(ThingStatusDetail.CONFIGURATION_ERROR, status.getStatusDetail());
        String description = status.getDescription();
        assertNotNull(description);
        assertFalse(description.contains("wrong-value"), description);
        String fingerprint = SecretCheck.of("wrong-value", null).fingerprint();
        assertFalse(description.contains(fingerprint), description);
    }

    @Test
    void secretWithoutExpectedHashGoesOnline() {
        handler(Map.of("secret", "anything"), Map.of()).initialize();
        assertEquals(ThingStatus.ONLINE, lastStatus().getStatus());
    }

    @Test
    void channelConfigurationIsChecked() {
        handler(Map.of("secret", "x"), Map.of("secret", "correct-horse", "expectedSha256", HASH)).initialize();
        verify(callback).stateUpdated(new ChannelUID(THING_UID, CHANNEL_CHANNEL_CHECK),
                new StringType(HASH.substring(0, 8) + " match"));
    }

    @Test
    void unresolvableChannelReferenceIsReportedOnTheChannel() {
        when(callback.resolveConfiguration(any(Channel.class), any()))
                .thenThrow(new IllegalArgumentException("Cannot resolve ${SECRET:missing}: NOT_FOUND"));
        SecretsTestHandler handler = handler(Map.of("secret", "correct-horse", "expectedSha256", HASH),
                Map.of("secret", "${SECRET:missing}", "expectedSha256", HASH));
        handler.initialize();
        assertEquals(ThingStatus.ONLINE, lastStatus().getStatus());
        verify(callback).stateUpdated(new ChannelUID(THING_UID, CHANNEL_CHANNEL_CHECK),
                new StringType(SecretsTestHandler.UNRESOLVED));
    }

    @Test
    void saveWritesTheResolvedConfiguration() {
        // the framework resolves the reference; the handler must write the resolved value, so that the framework
        // has to turn it back into the reference
        when(callback.resolveConfiguration(any(Thing.class), any())).thenAnswer(invocation -> {
            Configuration resolved = new Configuration(invocation.<Configuration> getArgument(1));
            resolved.put("secret", "correct-horse");
            return resolved;
        });
        List<Configuration> written = new ArrayList<>();
        Thing thing = ThingBuilder.create(THING_TYPE_CHECK, THING_UID)
                .withConfiguration(new Configuration(Map.of("secret", "${SECRET:router}", "expectedSha256", HASH)))
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, CHANNEL_SAVE), "Switch").build()).build();
        SecretsTestHandler handler = new SecretsTestHandler(thing) {
            @Override
            protected void updateConfiguration(Configuration configuration) {
                written.add(new Configuration(configuration));
                super.updateConfiguration(configuration);
            }
        };
        handler.setCallback(callback);
        handler.initialize();
        handler.handleCommand(new ChannelUID(THING_UID, CHANNEL_SAVE), OnOffType.ON);

        assertEquals(1, written.size());
        assertEquals("correct-horse", written.get(0).get("secret"));
        assertNotNull(written.get(0).get(PARAMETER_LAST_SAVED));
        ArgumentCaptor<Thing> saved = ArgumentCaptor.forClass(Thing.class);
        verify(callback).thingUpdated(saved.capture());
        assertEquals("${SECRET:router}", saved.getValue().getConfiguration().get("secret"),
                "the framework keeps the reference");
        verify(callback).stateUpdated(new ChannelUID(THING_UID, CHANNEL_SAVE), OnOffType.OFF);
    }
}
