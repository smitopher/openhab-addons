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
package org.openhab.secrets.local.internal;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyManager;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.PlatformKeyException;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Offers the actions on the key of this add-on to the console and to the Main UI.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = { EncryptionKeyManager.class, LocalKeyManager.class })
public class LocalKeyManager implements EncryptionKeyManager {

    private static final String SYSTEMD_BACKEND = "systemd-creds";
    /**
     * The control group of a service ends with the name of its unit, for example
     * {@code 0::/system.slice/openhab.service}.
     */
    private static final Pattern SERVICE = Pattern.compile("/([A-Za-z0-9_.@-]+)\\.service$", Pattern.MULTILINE);
    private static final Path CONTROL_GROUP = Path.of("/proc/self/cgroup");
    private static final String DEFAULT_SERVICE = "openhab";
    /**
     * The arguments are the name of the key and the name of the service. Every openHAB on a host reads its key from the
     * same folder, so
     * the commands keep a key that is there already.
     */
    private static final String SETUP_COMMAND = """
            sudo mkdir -p /etc/credstore.openhab /etc/systemd/system/%2$s.service.d
            sudo test -e /etc/credstore.openhab/%1$s || head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=tpm2 --name=%1$s - /etc/credstore.openhab/%1$s
            printf '[Service]\\nLoadCredentialEncrypted=%1$s:/etc/credstore.openhab/%1$s\\n' | sudo tee /etc/systemd/system/%2$s.service.d/secrets-local.conf
            sudo systemctl daemon-reload
            sudo systemctl restart %2$s
            """;

    static final String UNKNOWN_KEY = "that this host cannot open";

    private final Logger logger = LoggerFactory.getLogger(LocalKeyManager.class);
    private final LocalKeyStore keyStore;
    private final ComponentContext componentContext;

    @Activate
    public LocalKeyManager(final @Reference LocalKeyStore keyStore, ComponentContext componentContext) {
        this.keyStore = keyStore;
        this.componentContext = componentContext;
    }

    @Override
    public String getProviderId() {
        return LocalEncryptionProvider.PROVIDER_ID;
    }

    String getBackendId() {
        return keyStore.backendId();
    }

    @Override
    public EncryptionKeyState getKeyState() {
        try {
            Optional<LocalKey> key = keyStore.load();
            return new EncryptionKeyState(key.map(LocalKey::id).orElse(null),
                    key.isPresent() && keyStore.isRecoveryShown(key.get()), keyStore.isWritable(), null,
                    key.isPresent() ? null : setupCommand(), key.isPresent() && keyStore.isExposed(key.get()));
        } catch (PlatformKeyException e) {
            return new EncryptionKeyState(null, false, keyStore.isWritable(), String.valueOf(e.getMessage()), null,
                    false);
        }
    }

    @Override
    public synchronized char[] takeRecoveryKey() throws EncryptionKeyException {
        LocalKey key = load().orElseThrow(LocalKeyManager::noKey);
        if (keyStore.isRecoveryShown(key)) {
            throw new EncryptionKeyException(Reason.ALREADY_SHOWN, "The recovery key was already shown.");
        }
        // recorded first, so that nobody sees the key if the record fails
        setRecoveryShown(key);
        return key.toRecoveryKey().toCharArray();
    }

    @Override
    public synchronized void restoreKey(char[] recoveryKey, boolean replace) throws EncryptionKeyException {
        checkWritable("An administrator must seal the recovery key, see the README of the add-on.");
        LocalKey restored;
        try {
            restored = LocalKey.fromRecoveryKey(new String(recoveryKey));
        } catch (IllegalArgumentException e) {
            throw new EncryptionKeyException(Reason.INVALID_RECOVERY_KEY, String.valueOf(e.getMessage()), e);
        }
        String currentId = currentKeyId();
        if (restored.id().equals(currentId)) {
            return;
        }
        if (currentId != null && !replace) {
            throw new EncryptionKeyException(Reason.OTHER_KEY_EXISTS, "This host already has a key (" + currentId
                    + "). Values that it encrypted do not work after you replace it.");
        }
        store(restored);
        try {
            keyStore.setRecoveryShown(restored);
        } catch (IOException e) {
            // the key is in use already, and the only effect is that openHAB offers its recovery key once more
            logger.debug("Cannot record that the recovery key was shown: {}", e.getMessage());
        }
        restartProvider();
    }

    @Override
    public synchronized void resetKey() throws EncryptionKeyException {
        checkWritable("An administrator must seal a new key, see the README of the add-on.");
        if (currentKeyId() == null) {
            throw noKey();
        }
        store(LocalKey.random());
        restartProvider();
    }

    /**
     * @return the id of the key, {@value #UNKNOWN_KEY} if a key exists that cannot be opened, or <code>null</code> if
     *         there is no key
     */
    private @Nullable String currentKeyId() {
        try {
            return keyStore.load().map(LocalKey::id).orElse(null);
        } catch (PlatformKeyException e) {
            return UNKNOWN_KEY;
        }
    }

    private @Nullable String setupCommand() {
        return !keyStore.isWritable() && SYSTEMD_BACKEND.equals(keyStore.backendId()) ? setupCommand(readControlGroup())
                : null;
    }

    /**
     * Returns the commands for the service that runs this openHAB, because a host can run a second openHAB as another
     * service.
     */
    static String setupCommand(String controlGroup) {
        Matcher matcher = SERVICE.matcher(controlGroup);
        return SETUP_COMMAND.formatted(LocalKeyStore.KEY_NAME, matcher.find() ? matcher.group(1) : DEFAULT_SERVICE);
    }

    private String readControlGroup() {
        try {
            return Files.readString(CONTROL_GROUP);
        } catch (IOException e) {
            logger.debug("Cannot read the name of the service from {}", CONTROL_GROUP, e);
            return "";
        }
    }

    private Optional<LocalKey> load() throws EncryptionKeyException {
        try {
            return keyStore.load();
        } catch (PlatformKeyException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
    }

    private void store(LocalKey key) throws EncryptionKeyException {
        try {
            keyStore.store(key);
        } catch (PlatformKeyException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
    }

    private void setRecoveryShown(LocalKey key) throws EncryptionKeyException {
        try {
            keyStore.setRecoveryShown(key);
        } catch (IOException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE,
                    "Cannot record that the recovery key was shown: " + e.getMessage(), e);
        }
    }

    private void checkWritable(String whatToDo) throws EncryptionKeyException {
        if (!keyStore.isWritable()) {
            throw new EncryptionKeyException(Reason.READ_ONLY,
                    "openHAB cannot write to the backend '" + keyStore.backendId() + "'. " + whatToDo);
        }
    }

    private static EncryptionKeyException noKey() {
        return new EncryptionKeyException(Reason.NO_KEY,
                "This host has no key yet. The first value that you encrypt creates it.");
    }

    // a new registration makes core resolve the references again at once
    private void restartProvider() {
        componentContext.disableComponent(LocalEncryptionProvider.COMPONENT_NAME);
        componentContext.enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }
}
