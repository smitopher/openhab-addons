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

import static org.openhab.binding.lutron.internal.LutronBindingConstants.CHANNEL_LOW_BATTERY;
import static org.openhab.binding.lutron.internal.LutronBindingConstants.PROPERTY_LIP_INTEGRATION_ID;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.lutron.internal.protocol.DeviceCommand;
import org.openhab.binding.lutron.internal.protocol.GroupCommand;
import org.openhab.binding.lutron.internal.protocol.LutronCommandNew;
import org.openhab.binding.lutron.internal.protocol.LutronDuration;
import org.openhab.binding.lutron.internal.protocol.ModeCommand;
import org.openhab.binding.lutron.internal.protocol.OutputCommand;
import org.openhab.binding.lutron.internal.protocol.SysvarCommand;
import org.openhab.binding.lutron.internal.protocol.TimeclockCommand;
import org.openhab.binding.lutron.internal.protocol.lip.LutronCommandType;
import org.openhab.binding.lutron.internal.protocol.lip.LutronOperation;
import org.openhab.binding.lutron.internal.protocol.lip.TargetType;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.Channel;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.DefaultSystemChannelTypeProvider;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.binding.BaseThingHandler;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.types.State;
import org.openhab.core.types.UnDefType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Base type for all Lutron thing handlers.
 *
 * @author Allan Tong - Initial contribution
 * @author Bob Adair - Added additional commands and methods for status and state management. Added TargetType to
 *         LutronCommand for LEAP bridge.
 * @author Christopher Smith - Battery status, LIP IDs
 */
@NonNullByDefault
public abstract class LutronHandler extends BaseThingHandler {
    private final Logger logger = LoggerFactory.getLogger(LutronHandler.class);

    public LutronHandler(Thing thing) {
        super(thing);
    }

    public abstract int getIntegrationId();

    public abstract void handleUpdate(LutronCommandType type, String... parameters);

    /**
     * Queries for any device state needed at initialization time or after losing connectivity to the bridge, and
     * updates device status. Will be called when bridge status changes to ONLINE and thing has status
     * OFFLINE:BRIDGE_OFFLINE.
     */
    protected abstract void initDeviceState();

    /**
     * Called when changing thing status to offline. Subclasses may override to take any needed actions.
     */
    protected void thingOfflineNotify() {
    }

    protected @Nullable LutronBridgeHandler getBridgeHandler() {
        Bridge bridge = getBridge();

        return bridge == null ? null : (LutronBridgeHandler) bridge.getHandler();
    }

    @Override
    public void bridgeStatusChanged(ThingStatusInfo bridgeStatusInfo) {
        logger.debug("Bridge status changed to {} for lutron device handler {}", bridgeStatusInfo.getStatus(),
                getIntegrationId());

        if (bridgeStatusInfo.getStatus() == ThingStatus.ONLINE
                && getThing().getStatusInfo().getStatusDetail() == ThingStatusDetail.BRIDGE_OFFLINE) {
            initDeviceState();

        } else if (bridgeStatusInfo.getStatus() == ThingStatus.OFFLINE) {
            updateStatus(ThingStatusDetail.BRIDGE_OFFLINE);
            thingOfflineNotify();
        }
    }

    /**
     * Shows the Integration Protocol (LIP) ID of the device on a LEAP bridge, which helps to move Things from an
     * ipbridge.
     *
     * @param lipId the LIP ID, or null to remove the property when the bridge lists no LIP ID for the device
     */
    void updateLipIntegrationId(@Nullable Integer lipId) {
        updateProperty(PROPERTY_LIP_INTEGRATION_ID, lipId == null ? null : String.valueOf(lipId));
    }

    /**
     * Handles a LEAP battery level of the device: Low, Good or Unknown. Only battery-powered devices use it.
     */
    void handleBatteryLevel(String level) {
    }

    /**
     * Whether the bridge of this Thing reports battery levels: true on a Caseta LEAP bridge, false on a processor or
     * another bridge type, and null while the bridge handler is missing or a LEAP bridge does not yet know its system
     * type.
     */
    protected @Nullable Boolean bridgeReportsBatteryLevels() {
        LutronBridgeHandler bridgeHandler = getBridgeHandler();
        if (bridgeHandler instanceof LeapBridgeHandler leapBridge) {
            return leapBridge.reportsBatteryLevels();
        }
        return bridgeHandler == null ? null : Boolean.FALSE;
    }

    protected boolean hasLowBatteryChannel() {
        return getThing().getChannel(CHANNEL_LOW_BATTERY) != null;
    }

    protected Channel createLowBatteryChannel() {
        return ChannelBuilder.create(new ChannelUID(getThing().getUID(), CHANNEL_LOW_BATTERY), "Switch")
                .withType(DefaultSystemChannelTypeProvider.SYSTEM_CHANNEL_LOW_BATTERY.getUID()).build();
    }

    protected static State lowBatteryState(String level) {
        return switch (level) {
            case "Low" -> OnOffType.ON;
            case "Good" -> OnOffType.OFF;
            default -> UnDefType.UNDEF;
        };
    }

    /**
     * Sends the battery level that the bridge last reported for this device to {@link #handleBatteryLevel}.
     */
    protected void refreshBatteryLevel() {
        if (getBridgeHandler() instanceof LeapBridgeHandler leapBridge) {
            String level = leapBridge.getBatteryLevel(getIntegrationId());
            if (level != null) {
                handleBatteryLevel(level);
            }
        }
    }

    /**
     * Updates the low battery channel of a device that may or may not run on batteries, such as a shade. The channel
     * is added when the bridge first reports a known level, so a wired device never gets one.
     */
    protected void updateOptionalLowBattery(String level) {
        boolean hasChannel = hasLowBatteryChannel();
        if (!hasChannel && lowBatteryState(level) != UnDefType.UNDEF
                && Boolean.TRUE.equals(bridgeReportsBatteryLevels())) {
            updateThing(editThing().withChannel(createLowBatteryChannel()).build());
            hasChannel = true;
        }
        if (hasChannel) {
            updateState(CHANNEL_LOW_BATTERY, lowBatteryState(level));
        }
    }

    /**
     * Removes the optional low battery channel once the bridge is known not to report battery levels, for example
     * after the Thing moved to another bridge.
     */
    protected void removeUnsupportedLowBattery() {
        if (Boolean.FALSE.equals(bridgeReportsBatteryLevels()) && hasLowBatteryChannel()) {
            updateThing(editThing().withoutChannel(new ChannelUID(getThing().getUID(), CHANNEL_LOW_BATTERY)).build());
        }
    }

    protected void sendCommand(LutronCommandNew command) {
        Bridge bridge = getBridge();
        if (bridge == null) {
            logger.debug("Bridge unavailable while sending command for Thing: {}", thing.getUID());
            return;
        }
        LutronBridgeHandler bridgeHandler = (LutronBridgeHandler) bridge.getHandler();

        if (bridgeHandler == null) {
            updateStatus(ThingStatusDetail.BRIDGE_OFFLINE, "No bridge associated");
            thingOfflineNotify();
        } else {
            bridgeHandler.sendCommand(command);
        }
    }

    protected void output(TargetType type, int action, @Nullable Number parameter, @Nullable LutronDuration fade,
            @Nullable LutronDuration delay) {
        sendCommand(
                new OutputCommand(type, LutronOperation.EXECUTE, getIntegrationId(), action, parameter, fade, delay));
    }

    protected void queryOutput(TargetType type, int action) {
        sendCommand(
                new OutputCommand(type, LutronOperation.QUERY, getIntegrationId(), action, (Integer) null, null, null));
    }

    protected void device(TargetType type, Integer component, @Nullable Integer leapComponent, Integer action,
            @Nullable Object parameter) {
        sendCommand(new DeviceCommand(type, LutronOperation.EXECUTE, getIntegrationId(), component, leapComponent,
                action, parameter));
    }

    protected void queryDevice(TargetType type, Integer component, Integer action) {
        sendCommand(new DeviceCommand(type, LutronOperation.QUERY, getIntegrationId(), component, null, action, null));
    }

    protected void timeclock(Integer action, @Nullable Object parameter, @Nullable Boolean enable) {
        sendCommand(new TimeclockCommand(LutronOperation.EXECUTE, getIntegrationId(), action, parameter, enable));
    }

    protected void queryTimeclock(Integer action) {
        sendCommand(new TimeclockCommand(LutronOperation.QUERY, getIntegrationId(), action, null, null));
    }

    protected void sysvar(Integer action, Object parameter) {
        sendCommand(new SysvarCommand(LutronOperation.EXECUTE, getIntegrationId(), action, parameter));
    }

    protected void querySysvar(Integer action) {
        sendCommand(new SysvarCommand(LutronOperation.QUERY, getIntegrationId(), action, null));
    }

    protected void greenMode(Integer action, @Nullable Integer parameter) {
        sendCommand(new ModeCommand(LutronOperation.EXECUTE, getIntegrationId(), action, parameter));
    }

    protected void queryGreenMode(Integer action) {
        sendCommand(new ModeCommand(LutronOperation.QUERY, getIntegrationId(), action, null));
    }

    protected void queryGroup(Integer action) {
        sendCommand(new GroupCommand(LutronOperation.QUERY, getIntegrationId(), action, null));
    }
}
