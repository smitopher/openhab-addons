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

/**
 * The configuration of the OpenBao add-on, as the user enters it.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class OpenBaoConfiguration {
    public static final String MODE_EXTERNAL = "external";
    public static final String MODE_EMBEDDED = "embedded";

    public String mode = MODE_EMBEDDED;
    public String url = "";
    public String caCertificate = "";
    public String namespace = "";
    public String roleId = "";
    public String wrappingToken = "";
    public String kvMount = "secret";
    public String kvPathPrefix = "openhab";
    public String transitMount = "transit";
    public String transitKey = "openhab";
    public String baoPath = "";
    public int port = 8210;
    public boolean webUi = false;
}
