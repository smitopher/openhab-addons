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
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.io.console.Console;
import org.openhab.core.io.console.extensions.AbstractConsoleCommandExtension;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;

/**
 * The console command <code>openhab:local</code>.
 * <p>
 * It exists also without a platform secure storage, so that <code>status</code> can say what is missing. No command
 * decrypts a value.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = ConsoleCommandExtension.class)
public class LocalConsoleCommand extends AbstractConsoleCommandExtension {

    static final String STATUS = "status";
    static final String ENCRYPT = "encrypt";
    static final String RECOVERY = "recovery";
    static final String RESTORE = "restore";
    static final String RESET = "reset";
    static final String REPLACE_WORD = "REPLACE";
    static final String RESET_WORD = "RESET";

    private static final Character MASK = '*';
    private static final String NO_STORAGE = "This host has no storage for the key. Open the settings \"Secrets Platform"
            + " Storage\" in the Main UI and choose a backend. Without a TPM, a Secure Enclave or a token, only the"
            + " backend 'software' works. It is NOT SECURE: anyone with a copy of userdata can read every secret.";

    private final SecretService secretService;
    private final ComponentContext componentContext;

    // available only while the platform secure storage is available
    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile @Nullable LocalKeyStore keyStore;

    @Activate
    public LocalConsoleCommand(final @Reference SecretService secretService, ComponentContext componentContext) {
        super(LocalEncryptionProvider.PROVIDER_ID, "Encrypt values for the configuration with a key of this host.");
        this.secretService = secretService;
        this.componentContext = componentContext;
    }

    @Override
    public List<String> getUsages() {
        return List.of(buildCommandUsage(STATUS, "shows the state of the key, and what to do next"), buildCommandUsage(
                ENCRYPT + " <UID> <parameter>",
                "asks for a value and prints an ${ENCRYPTED:} value for this parameter of this Thing or channel"),
                buildCommandUsage(RECOVERY, "shows the recovery key once"),
                buildCommandUsage(RESTORE, "asks for a recovery key and uses it on this host"),
                buildCommandUsage(RESET, "makes a new key, when the recovery key is lost"));
    }

    @Override
    public void execute(String[] args, Console console) {
        String subcommand = args.length > 0 ? args[0] : "";
        int expected = ENCRYPT.equals(subcommand) ? 3 : 1;
        if (args.length != expected || !List.of(STATUS, ENCRYPT, RECOVERY, RESTORE, RESET).contains(subcommand)) {
            printUsage(console);
            return;
        }
        LocalKeyStore store = keyStore;
        if (store == null) {
            console.println(NO_STORAGE);
            return;
        }
        try {
            switch (subcommand) {
                case STATUS -> status(store, console);
                case ENCRYPT -> encrypt(args[1], args[2], console);
                case RECOVERY -> recovery(store, console);
                case RESTORE -> restore(store, console);
                default -> reset(store, console);
            }
        } catch (UnsupportedOperationException e) {
            console.println("This console cannot read hidden input. Use the Karaf console.");
        } catch (PlatformKeyException | SecretProviderException | IOException | IllegalArgumentException e) {
            console.println(String.valueOf(e.getMessage()));
        }
    }

    private void status(LocalKeyStore store, Console console) throws PlatformKeyException {
        console.println("Backend: " + store.backendId()
                + ("software".equals(store.backendId())
                        ? " (NOT SECURE: anyone with a copy of userdata can read every" + " secret)"
                        : ""));
        Optional<LocalKey> key = store.load();
        if (key.isPresent()) {
            console.println("Key: " + key.get().id());
            console.println(store.isRecoveryShown(key.get()) ? "Recovery key: already shown"
                    : "Recovery key: not shown yet. Run 'openhab:local " + RECOVERY + "' and keep the key offline.");
        } else {
            console.println(store.isWritable()
                    ? "Key: none. The first 'openhab:local " + ENCRYPT + "' creates it. If your configuration already"
                            + " has encrypted values, run 'openhab:local " + RESTORE + "' instead."
                    : "Key: none. openHAB cannot write to this backend, so an administrator must seal the key, see the"
                            + " README of the add-on.");
        }
    }

    private void encrypt(String uid, String parameter, Console console) throws SecretProviderException, IOException {
        String value = console.readLine("Value: ", MASK);
        if (value.isEmpty()) {
            console.println("The value is empty, so nothing was encrypted.");
            return;
        }
        // asks twice, because a typing error in a hidden value is not visible
        if (!value.equals(console.readLine("Value again: ", MASK))) {
            console.println("The two values differ, so nothing was encrypted.");
            return;
        }
        char[] plaintext = value.toCharArray();
        try {
            console.println(
                    secretService.encrypt(LocalEncryptionProvider.PROVIDER_ID, plaintext, uid + "/" + parameter));
        } finally {
            Arrays.fill(plaintext, '\0');
        }
        console.println("It works only for the parameter '" + parameter + "' of '" + uid + "'.");
    }

    private void recovery(LocalKeyStore store, Console console) throws PlatformKeyException, IOException {
        Optional<LocalKey> key = store.load();
        if (key.isEmpty()) {
            console.println("This host has no key yet. The first 'openhab:local " + ENCRYPT + "' creates it.");
            return;
        }
        if (store.isRecoveryShown(key.get())) {
            console.println("The recovery key was already shown.");
            return;
        }
        // recorded first, so that the key is not on the screen if the record fails
        store.setRecoveryShown(key.get());
        console.println("Recovery key of the key " + key.get().id() + ":");
        console.println("");
        console.println("    " + key.get().toRecoveryKey());
        console.println("");
        console.println(
                "Write it down now and keep it offline. This command does not show it again. Anyone with this key"
                        + " and your configuration can read every encrypted value. Without it, the values are lost when this host"
                        + " fails.");
    }

    private void restore(LocalKeyStore store, Console console) throws PlatformKeyException, IOException {
        if (!store.isWritable()) {
            console.println("openHAB cannot write to the backend '" + store.backendId()
                    + "'. An administrator must seal the recovery key, see the README of the add-on.");
            return;
        }
        LocalKey restored = LocalKey.fromRecoveryKey(console.readLine("Recovery key: ", MASK));
        String currentId = null;
        try {
            currentId = store.load().map(LocalKey::id).orElse(null);
        } catch (PlatformKeyException e) {
            currentId = "that this host cannot open";
        }
        if (restored.id().equals(currentId)) {
            console.println("This host already uses the key " + restored.id() + ".");
            return;
        }
        if (currentId != null) {
            console.println("This host already has a key (" + currentId
                    + "). Values that it encrypted do not work after" + " you replace it.");
            if (!REPLACE_WORD.equals(console.readLine("Type " + REPLACE_WORD + " to replace it: ", null).trim())) {
                console.println("Nothing was changed.");
                return;
            }
        }
        store.store(restored);
        store.setRecoveryShown(restored);
        restartProvider();
        console.println("Restored the key " + restored.id() + ". Things with its encrypted values start now.");
    }

    private void reset(LocalKeyStore store, Console console) throws PlatformKeyException, IOException {
        if (!store.isWritable()) {
            console.println("openHAB cannot write to the backend '" + store.backendId()
                    + "'. An administrator must seal a new key, see the README of the add-on.");
            return;
        }
        try {
            if (store.load().isEmpty()) {
                console.println("This host has no key yet. The first 'openhab:local " + ENCRYPT + "' creates it.");
                return;
            }
        } catch (PlatformKeyException e) {
            console.println("This host cannot open its key: " + e.getMessage());
        }
        console.println("A reset replaces the key of this host. It cannot be undone. Every existing"
                + " ${ENCRYPTED:local/...} value stops working, and you must encrypt each of them again. Only the"
                + " recovery key of the old key can make the old values work again.");
        if (!RESET_WORD.equals(console.readLine("Type " + RESET_WORD + " to make a new key: ", null).trim())) {
            console.println("Nothing was changed.");
            return;
        }
        LocalKey key = LocalKey.random();
        store.store(key);
        restartProvider();
        console.println("Made the new key " + key.id() + ". Run 'openhab:local " + RECOVERY
                + "' and keep its recovery key offline. Then encrypt your values again now: a Thing that runs keeps its old"
                + " value only until it restarts.");
    }

    // a new registration makes core resolve the references again at once
    private void restartProvider() {
        componentContext.disableComponent(LocalEncryptionProvider.COMPONENT_NAME);
        componentContext.enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }
}
