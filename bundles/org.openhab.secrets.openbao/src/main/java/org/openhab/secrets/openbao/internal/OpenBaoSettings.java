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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * The checked settings of the add-on.
 *
 * @param serverUri the address of the server, without a path, for example <code>https://bao.example.org:8200</code>
 * @param caCertificate the PEM certificate of the CA, or <code>null</code> for the Java trust store
 * @param namespace the namespace, or <code>null</code> for the root namespace
 * @param roleId the AppRole role_id
 * @param kvMount the mount of the KV version 2 engine
 * @param kvPathPrefix the path in the KV engine under which the secrets are, or an empty string
 * @param transitMount the mount of the Transit engine
 * @param transitKey the name of the Transit key
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
record OpenBaoSettings(URI serverUri, @Nullable String caCertificate, @Nullable String namespace, String roleId,
        String kvMount, String kvPathPrefix, String transitMount, String transitKey) {

    private static final Pattern IPV4_LOOPBACK = Pattern.compile("127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}");

    /**
     * Checks a configuration.
     *
     * @param config the configuration
     * @return the settings
     * @throws IllegalArgumentException if a setting is not valid. The message names the setting.
     */
    static OpenBaoSettings of(OpenBaoConfiguration config) {
        URI serverUri = parseUrl(config.url.trim());
        String roleId = config.roleId.trim();
        if (roleId.isEmpty()) {
            throw new IllegalArgumentException("The setting 'roleId' is empty.");
        }
        String caCertificate = config.caCertificate.trim();
        String namespace = config.namespace.trim();
        if (!namespace.isEmpty() && !SecretName.isValidPath(namespace)) {
            throw new IllegalArgumentException("The setting 'namespace' is not a valid path.");
        }
        return new OpenBaoSettings(serverUri, caCertificate.isEmpty() ? null : caCertificate,
                namespace.isEmpty() ? null : namespace, roleId, mount(config.kvMount, "kvMount"), kvPathPrefix(config),
                mount(config.transitMount, "transitMount"), segment(config.transitKey, "transitKey"));
    }

    /**
     * Checks a configuration of embedded mode. The address is the loopback address with the configured port, and the
     * role ID is empty, because embedded mode creates the AppRole itself.
     *
     * @param config the configuration
     * @return the settings
     * @throws IllegalArgumentException if a setting is not valid. The message names the setting.
     */
    static OpenBaoSettings embedded(OpenBaoConfiguration config) {
        // the cluster port is the next one
        if (config.port < 1024 || config.port > 65534) {
            throw new IllegalArgumentException("The setting 'port' must be between 1024 and 65534.");
        }
        return new OpenBaoSettings(URI.create("https://127.0.0.1:" + config.port), null, null, "",
                mount(config.kvMount, "kvMount"), kvPathPrefix(config), mount(config.transitMount, "transitMount"),
                segment(config.transitKey, "transitKey"));
    }

    /**
     * @return a copy with another role ID
     */
    OpenBaoSettings withRoleId(String newRoleId) {
        return new OpenBaoSettings(serverUri, caCertificate, namespace, newRoleId, kvMount, kvPathPrefix, transitMount,
                transitKey);
    }

    private static String kvPathPrefix(OpenBaoConfiguration config) {
        String kvPathPrefix = trimSlashes(config.kvPathPrefix);
        if (!kvPathPrefix.isEmpty() && !SecretName.isValidPath(kvPathPrefix)) {
            throw new IllegalArgumentException("The setting 'kvPathPrefix' is not a valid path.");
        }
        return kvPathPrefix;
    }

    /**
     * @return <code>true</code> if the server is on this host
     */
    boolean isLoopback() {
        String host = serverUri.getHost();
        return host != null && isLoopback(host);
    }

    /**
     * @return the address of the OpenBao web UI
     */
    URI managementUri() {
        return URI.create(serverUri + "/ui/");
    }

    /**
     * @param path the path of the secret in the KV engine, without the prefix
     * @return the path of the secret under the prefix
     */
    String kvPath(String path) {
        return kvPathPrefix.isEmpty() ? path : kvPathPrefix + "/" + path;
    }

    private static URI parseUrl(String url) {
        if (url.isEmpty()) {
            throw new IllegalArgumentException("The setting 'url' is empty.");
        }
        URI uri;
        try {
            uri = new URI(url.endsWith("/") ? url.substring(0, url.length() - 1) : url);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("The setting 'url' is not a valid address.", e);
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (host == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !uri.getRawPath().isEmpty()) {
            throw new IllegalArgumentException(
                    "The setting 'url' must have the form https://host or https://host:port.");
        }
        if ("http".equalsIgnoreCase(scheme)) {
            if (!isLoopback(host)) {
                throw new IllegalArgumentException(
                        "The setting 'url' uses http for another host. Use https, because the requests carry secrets.");
            }
        } else if (!"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("The setting 'url' must start with https://.");
        }
        return uri;
    }

    // Decided from the host name alone, so that no DNS lookup can turn a remote host into a loopback address.
    private static boolean isLoopback(String host) {
        return "localhost".equalsIgnoreCase(host) || IPV4_LOOPBACK.matcher(host).matches() || "[::1]".equals(host);
    }

    private static String mount(String value, String setting) {
        String mount = trimSlashes(value);
        if (!SecretName.isValidPath(mount)) {
            throw new IllegalArgumentException("The setting '" + setting + "' is not a valid path.");
        }
        return mount;
    }

    private static String segment(String value, String setting) {
        String segment = value.trim();
        if (!SecretName.isValidSegment(segment)) {
            throw new IllegalArgumentException("The setting '" + setting + "' is not a valid name.");
        }
        return segment;
    }

    private static String trimSlashes(String value) {
        String trimmed = value.trim();
        int start = 0;
        int end = trimmed.length();
        while (start < end && trimmed.charAt(start) == '/') {
            start++;
        }
        while (end > start && trimmed.charAt(end - 1) == '/') {
            end--;
        }
        return trimmed.substring(start, end);
    }
}
