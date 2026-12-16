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
import static org.mockito.Mockito.*;

import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.Channel;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingTypeUID;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.ThingHandlerCallback;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.thing.binding.builder.ThingBuilder;
import org.openhab.core.types.RefreshType;

/**
 * Tests the low battery channel of shades and blinds, which only battery-powered shades on a Caseta LEAP bridge get.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class ShadeBatteryTest {

    private static final ThingUID BRIDGE_UID = new ThingUID("lutron", "leapbridge", "test");

    private final Bridge bridge = mock(Bridge.class);
    private final LeapBridgeHandler leapBridge = mock(LeapBridgeHandler.class);
    private final ThingHandlerCallback callback = mock(ThingHandlerCallback.class);

    ShadeBatteryTest() {
        when(callback.getBridge(BRIDGE_UID)).thenReturn(bridge);
        when(bridge.getHandler()).thenReturn(leapBridge);
        when(bridge.getStatus()).thenReturn(ThingStatus.OFFLINE);
    }

    @ParameterizedTest
    @ValueSource(strings = { "shade", "blind" })
    void knownLevelOnACasetaBridgeAddsTheChannel(String type) {
        when(leapBridge.reportsBatteryLevels()).thenReturn(true);
        LutronHandler handler = createHandler(type, false);

        handler.handleBatteryLevel("Low");

        ArgumentCaptor<Thing> updated = ArgumentCaptor.forClass(Thing.class);
        verify(callback).thingUpdated(updated.capture());
        Channel channel = updated.getValue().getChannel("lowBattery");
        assertNotNull(channel);
        assertEquals("system:low-battery", String.valueOf(channel.getChannelTypeUID()));
        verify(callback).stateUpdated(lowBattery(type), OnOffType.ON);

        handler.handleBatteryLevel("Good");
        verify(callback).stateUpdated(lowBattery(type), OnOffType.OFF);
        verify(callback, times(1)).thingUpdated(any());
    }

    @Test
    void unknownLevelAddsNoChannel() {
        when(leapBridge.reportsBatteryLevels()).thenReturn(true);
        LutronHandler handler = createHandler("shade", false);

        handler.handleBatteryLevel("Unknown");

        verify(callback, never()).thingUpdated(any());
        verify(callback, never()).stateUpdated(any(), any());
    }

    @Test
    void processorAddsNoChannel() {
        when(leapBridge.reportsBatteryLevels()).thenReturn(false);
        LutronHandler handler = createHandler("shade", false);

        handler.handleBatteryLevel("Low");

        verify(callback, never()).thingUpdated(any());
        verify(callback, never()).stateUpdated(any(), any());
    }

    @ParameterizedTest
    @ValueSource(strings = { "shade", "blind" })
    void channelIsRemovedOnABridgeWithoutBatteryLevels(String type) {
        LutronHandler handler = createHandler(type, true);
        when(bridge.getHandler()).thenReturn(mock(IPBridgeHandler.class));

        handler.initialize();

        ArgumentCaptor<Thing> updated = ArgumentCaptor.forClass(Thing.class);
        verify(callback).thingUpdated(updated.capture());
        assertNull(updated.getValue().getChannel("lowBattery"));
    }

    @Test
    void channelStaysUntilTheSystemTypeIsKnown() {
        when(leapBridge.reportsBatteryLevels()).thenReturn(null);
        LutronHandler handler = createHandler("shade", true);

        handler.initialize();

        verify(callback, never()).thingUpdated(any());
    }

    @ParameterizedTest
    @ValueSource(strings = { "shade", "blind" })
    void refreshUsesTheLevelTheBridgeLastReported(String type) {
        when(leapBridge.reportsBatteryLevels()).thenReturn(true);
        when(leapBridge.getBatteryLevel(5)).thenReturn("Low");
        LutronHandler handler = createHandler(type, true);

        handler.handleCommand(lowBattery(type), RefreshType.REFRESH);
        verify(callback).stateUpdated(lowBattery(type), OnOffType.ON);

        handler.channelLinked(lowBattery(type));
        verify(callback, times(2)).stateUpdated(lowBattery(type), OnOffType.ON);
    }

    @Test
    void lipIntegrationIdIsShownAsAProperty() {
        LutronHandler handler = createHandler("shade", false);

        handler.updateLipIntegrationId(11);
        assertEquals("11", handler.getThing().getProperties().get("lipIntegrationId"));

        handler.updateLipIntegrationId(null);
        assertFalse(handler.getThing().getProperties().containsKey("lipIntegrationId"));
    }

    private static ChannelUID lowBattery(String type) {
        return new ChannelUID(new ThingUID("lutron", type, "test"), "lowBattery");
    }

    private LutronHandler createHandler(String type, boolean withChannel) {
        ThingUID uid = new ThingUID("lutron", type, "test");
        ThingBuilder builder = ThingBuilder.create(new ThingTypeUID("lutron", type), uid).withBridge(BRIDGE_UID)
                .withConfiguration(new Configuration(Map.of("integrationId", 5, "type", "Venetian")));
        if (withChannel) {
            builder.withChannel(ChannelBuilder.create(lowBattery(type), "Switch").build());
        }
        Thing thing = builder.build();
        LutronHandler handler = "blind".equals(type) ? new BlindHandler(thing) : new ShadeHandler(thing);
        handler.setCallback(callback);
        // The handlers read their integration ID in initialize(); without a bridge handler it leaves the channels
        when(bridge.getHandler()).thenReturn(null);
        handler.initialize();
        reset(callback);
        when(callback.getBridge(BRIDGE_UID)).thenReturn(bridge);
        when(bridge.getHandler()).thenReturn(leapBridge);
        return handler;
    }
}
