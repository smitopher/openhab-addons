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

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests {@link OpenBaoSettings}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoSettingsTest {

    private static OpenBaoConfiguration config(String url) {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.url = url;
        config.roleId = "role";
        return config;
    }

    @Test
    void defaultsAreValid() {
        OpenBaoSettings settings = OpenBaoSettings.of(config("https://bao.example.org:8200/"));
        assertEquals(URI.create("https://bao.example.org:8200"), settings.serverUri());
        assertEquals("secret", settings.kvMount());
        assertEquals("openhab/router", settings.kvPath("router"));
        assertEquals("transit", settings.transitMount());
        assertEquals("openhab", settings.transitKey());
        assertNull(settings.namespace());
        assertNull(settings.caCertificate());
        assertEquals(URI.create("https://bao.example.org:8200/ui/"), settings.managementUri());
    }

    @ParameterizedTest
    @ValueSource(strings = { "http://localhost:8200", "http://127.0.0.1:8200", "http://127.1.2.3", "http://[::1]:8200",
            "HTTPS://bao.example.org" })
    void loopbackHttpAndHttpsAreAccepted(String url) {
        assertDoesNotThrow(() -> OpenBaoSettings.of(config(url)));
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "http://bao.example.org:8200", "http://127.0.0.1.nip.io", "http://192.168.1.10",
            "ftp://bao.example.org", "https://bao.example.org/v1", "https://user@bao.example.org",
            "https://bao.example.org?x=1", "bao.example.org:8200", "https://" })
    void otherAddressesAreRefused(String url) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> OpenBaoSettings.of(config(url)));
        assertTrue(String.valueOf(e.getMessage()).contains("'url'"), String.valueOf(e.getMessage()));
    }

    @Test
    void emptyRoleIdIsRefused() {
        OpenBaoConfiguration config = config("https://bao.example.org");
        config.roleId = " ";
        assertThrows(IllegalArgumentException.class, () -> OpenBaoSettings.of(config));
    }

    @Test
    void slashesAroundPathsAreRemoved() {
        OpenBaoConfiguration config = config("https://bao.example.org");
        config.kvMount = "/kv/home/";
        config.kvPathPrefix = "/apps/openhab/";
        OpenBaoSettings settings = OpenBaoSettings.of(config);
        assertEquals("kv/home", settings.kvMount());
        assertEquals("apps/openhab/router", settings.kvPath("router"));
    }

    @Test
    void emptyPrefixUsesTheNameAsPath() {
        OpenBaoConfiguration config = config("https://bao.example.org");
        config.kvPathPrefix = "";
        assertEquals("router", OpenBaoSettings.of(config).kvPath("router"));
    }

    @Test
    void invalidPathsAreRefused() {
        OpenBaoConfiguration mount = config("https://bao.example.org");
        mount.kvMount = "a/../b";
        assertThrows(IllegalArgumentException.class, () -> OpenBaoSettings.of(mount));
        OpenBaoConfiguration key = config("https://bao.example.org");
        key.transitKey = "a/b";
        assertThrows(IllegalArgumentException.class, () -> OpenBaoSettings.of(key));
        OpenBaoConfiguration namespace = config("https://bao.example.org");
        namespace.namespace = "team a";
        assertThrows(IllegalArgumentException.class, () -> OpenBaoSettings.of(namespace));
    }

    @Test
    void embeddedModeUsesTheLoopbackAddress() {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.port = 8300;
        OpenBaoSettings settings = OpenBaoSettings.embedded(config);
        assertEquals(URI.create("https://127.0.0.1:8300"), settings.serverUri());
        assertTrue(settings.isLoopback());
        assertEquals("openhab/router", settings.kvPath("router"));
        assertEquals("role", settings.withRoleId("role").roleId());
    }

    @ParameterizedTest
    @ValueSource(ints = { 0, 80, 1023, 65535 })
    void embeddedPortOutsideTheRangeIsRefused(int port) {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        config.port = port;
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> OpenBaoSettings.embedded(config));
        assertTrue(String.valueOf(e.getMessage()).contains("'port'"), String.valueOf(e.getMessage()));
    }
}
