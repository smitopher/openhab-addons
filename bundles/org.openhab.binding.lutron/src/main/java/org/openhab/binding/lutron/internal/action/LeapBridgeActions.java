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
package org.openhab.binding.lutron.internal.action;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.lutron.internal.handler.LeapBridgeHandler;
import org.openhab.core.automation.annotation.ActionOutput;
import org.openhab.core.automation.annotation.RuleAction;
import org.openhab.core.thing.binding.ThingActions;
import org.openhab.core.thing.binding.ThingActionsScope;
import org.openhab.core.thing.binding.ThingHandler;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ServiceScope;

/**
 * Thing actions of the LEAP bridge, which pair openHAB with the bridge.
 *
 * @author Christopher Smith - Initial contribution
 */
@Component(scope = ServiceScope.PROTOTYPE, service = LeapBridgeActions.class)
@ThingActionsScope(name = "lutron")
@NonNullByDefault
public class LeapBridgeActions implements ThingActions {
    private @Nullable LeapBridgeHandler handler;

    @Override
    public void setThingHandler(@Nullable ThingHandler handler) {
        if (handler instanceof LeapBridgeHandler leapBridgeHandler) {
            this.handler = leapBridgeHandler;
        }
    }

    @Override
    public @Nullable ThingHandler getThingHandler() {
        return handler;
    }

    @RuleAction(label = "@text/action.pair.label", description = "@text/action.pair.description")
    public @ActionOutput(name = "result", type = "java.lang.String", label = "@text/action.pair.result") String pair() {
        LeapBridgeHandler leapBridgeHandler = handler;
        return leapBridgeHandler == null ? "The bridge is not initialized." : leapBridgeHandler.startPairing();
    }

    public static String pair(ThingActions actions) {
        return ((LeapBridgeActions) actions).pair();
    }
}
