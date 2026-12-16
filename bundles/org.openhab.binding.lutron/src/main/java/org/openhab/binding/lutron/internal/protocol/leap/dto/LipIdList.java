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
package org.openhab.binding.lutron.internal.protocol.leap.dto;

import java.util.List;

import org.openhab.binding.lutron.internal.protocol.leap.AbstractMessageBody;

import com.google.gson.annotations.SerializedName;

/**
 * LEAP LIPIdList object: the Integration Protocol (LIP) IDs of the devices and zones on a Caseta Smart Bridge Pro or a
 * RadioRA 2 Select main repeater, read from /server/2/id. The entries carry names but no LEAP hrefs.
 *
 * @author Christopher Smith - Initial contribution
 */
public class LipIdList extends AbstractMessageBody {
    @SerializedName("Devices")
    public List<Entry> devices = List.of();

    @SerializedName("Zones")
    public List<Entry> zones = List.of();

    public static class Entry {
        @SerializedName("Name")
        public String name;

        @SerializedName("ID")
        public int id;

        @SerializedName("Area")
        public NamedArea area;
    }

    public static class NamedArea {
        @SerializedName("Name")
        public String name;
    }
}
