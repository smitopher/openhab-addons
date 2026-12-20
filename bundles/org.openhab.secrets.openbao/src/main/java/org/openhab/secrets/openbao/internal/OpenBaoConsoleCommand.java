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

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.io.console.Console;
import org.openhab.core.io.console.extensions.AbstractConsoleCommandExtension;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretProviderException;

/**
 * The console command <code>openhab:openbao</code>.
 * <ul>
 * <li><code>recovery</code> shows the recovery key of the embedded server once, so that the key never goes to a log or
 * a file in plaintext.</li>
 * <li><code>put</code>, <code>remove</code>, <code>list</code> and <code>encrypt</code> manage secrets until the Main
 * UI has a page for them. In embedded mode no person has a token for OpenBao, so they are the only way. They ask for a
 * value with hidden input, so the value is not on the command line, in the console history or in a log.</li>
 * </ul>
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoConsoleCommand extends AbstractConsoleCommandExtension {

    static final String RECOVERY = "recovery";
    static final String PUT = "put";
    static final String REMOVE = "remove";
    static final String LIST = "list";
    static final String ENCRYPT = "encrypt";
    static final String USER = "user";
    static final String RESET = "reset";
    static final String RESET_WORD = "RESET";
    private static final Pattern USER_NAME = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");

    private static final Character MASK = '*';

    private final OpenBaoProvider provider;

    OpenBaoConsoleCommand(OpenBaoProvider provider) {
        super("openbao", "Manage the secrets in OpenBao and the embedded OpenBao server.");
        this.provider = provider;
    }

    @Override
    public List<String> getUsages() {
        return List.of(buildCommandUsage(PUT + " <name>", "asks for a value and stores it as ${SECRET:openbao/<name>}"),
                buildCommandUsage(REMOVE + " <name>", "deletes a secret"),
                buildCommandUsage(LIST, "lists the names of the secrets"),
                buildCommandUsage(ENCRYPT + " <UID> <parameter>",
                        "asks for a value and prints an ${ENCRYPTED:} value for this parameter of this Thing or channel"),
                buildCommandUsage(RECOVERY,
                        "shows the recovery key of the embedded OpenBao server once, and then deletes it"),
                buildCommandUsage(USER + " <name>",
                        "asks for a password, and lets this person log in to the web UI of the embedded OpenBao server"),
                buildCommandUsage(RESET, "deletes every secret of the embedded OpenBao server, and starts it empty"));
    }

    @Override
    public void execute(String[] args, Console console) {
        String subcommand = args.length > 0 ? args[0] : "";
        try {
            switch (subcommand) {
                case RECOVERY -> {
                    if (args.length == 1) {
                        recovery(console);
                        return;
                    }
                }
                case PUT -> {
                    if (args.length == 2) {
                        put(args[1], console);
                        return;
                    }
                }
                case REMOVE -> {
                    if (args.length == 2) {
                        provider.remove(args[1]);
                        console.println("Deleted the secret '" + args[1] + "'.");
                        return;
                    }
                }
                case LIST -> {
                    if (args.length == 1) {
                        list(console);
                        return;
                    }
                }
                case ENCRYPT -> {
                    if (args.length == 3) {
                        encrypt(args[1], args[2], console);
                        return;
                    }
                }
                case USER -> {
                    if (args.length == 2) {
                        user(args[1], console);
                        return;
                    }
                }
                case RESET -> {
                    if (args.length == 1) {
                        reset(console);
                        return;
                    }
                }
                default -> {
                }
            }
            printUsage(console);
        } catch (SecretProviderException | EmbeddedException | IOException | IllegalArgumentException e) {
            console.println(String.valueOf(e.getMessage()));
        }
    }

    private void recovery(Console console) throws EmbeddedException, IOException {
        Optional<String> recoveryKey = provider.takeRecoveryKey();
        if (recoveryKey.isEmpty()) {
            console.println("The recovery key was already shown, and openHAB no longer has a copy.");
            return;
        }
        console.println("Recovery key of the embedded OpenBao server:");
        console.println("");
        console.println("    " + recoveryKey.get());
        console.println("");
        console.println("Write it down or print it now, and keep it offline. openHAB deleted its copy, so this "
                + "command does not show it again. The key unseals the OpenBao data in userdata/openbao when the "
                + "hardware that seals it is lost.");
    }

    private void put(String name, Console console) throws SecretProviderException, IOException {
        // the name is checked before the value is asked for
        SecretName.parse(name);
        char @Nullable [] value = readValue(console);
        if (value == null) {
            return;
        }
        try {
            provider.put(name, value);
        } finally {
            Arrays.fill(value, '\0');
        }
        console.println("Stored. Use it as ${SECRET:" + OpenBaoProvider.PROVIDER_ID + "/" + name + "}");
    }

    private void user(String name, Console console) throws SecretProviderException, EmbeddedException, IOException {
        if (!USER_NAME.matcher(name).matches()) {
            console.println("A user name has up to 64 lowercase letters, digits, dots, hyphens and underscores.");
            return;
        }
        char @Nullable [] password = readValue(console, "Password");
        if (password == null) {
            return;
        }
        try {
            provider.setUserPassword(name, password);
        } finally {
            Arrays.fill(password, '\0');
        }
        console.println("Set the password of '" + name + "'. With the setting webUi on, log in to the web UI of the"
                + " embedded OpenBao server with the method Userpass. Each read of a value is in the audit log.");
    }

    private void reset(Console console) throws EmbeddedException, IOException {
        console.println("A reset deletes EVERY secret of the embedded OpenBao server, and its recovery key. It cannot"
                + " be undone. Things with ${SECRET:openbao/...} references wait until you store the values again,"
                + " and ${ENCRYPTED:openbao/...} values must be encrypted again.");
        String answer;
        try {
            answer = console.readLine("Type " + RESET_WORD + " to delete every secret: ", null);
        } catch (UnsupportedOperationException e) {
            console.println("This console cannot read input. Use the Karaf console.");
            return;
        }
        if (!RESET_WORD.equals(answer.trim())) {
            console.println("Nothing was deleted.");
            return;
        }
        provider.reset();
        console.println("Deleted every secret. The embedded OpenBao server starts again, empty. Show its new recovery"
                + " key with 'openhab:openbao " + RECOVERY + "'.");
    }

    private void list(Console console) throws SecretProviderException {
        List<SecretInfo> secrets = provider.list().stream().sorted(Comparator.comparing(SecretInfo::name)).toList();
        if (secrets.isEmpty()) {
            console.println("No secrets.");
            return;
        }
        for (SecretInfo secret : secrets) {
            Instant modified = secret.lastModified();
            console.println(secret.name() + (modified != null ? "  (changed " + modified + ")" : ""));
        }
    }

    private void encrypt(String uid, String parameter, Console console) throws SecretProviderException, IOException {
        char @Nullable [] value = readValue(console);
        if (value == null) {
            return;
        }
        String ciphertext;
        try {
            ciphertext = provider.encrypt(value, uid + "/" + parameter);
        } finally {
            Arrays.fill(value, '\0');
        }
        console.println("${ENCRYPTED:" + OpenBaoProvider.PROVIDER_ID + "/" + ciphertext + "}");
        console.println("It works only for the parameter '" + parameter + "' of '" + uid + "'.");
    }

    // asks twice, because a typing error in a hidden value is not visible
    private char @Nullable [] readValue(Console console) throws IOException {
        return readValue(console, "Value");
    }

    /**
     * @param label what the prompts ask for, for example "Value" or "Password"
     */
    private char @Nullable [] readValue(Console console, String label) throws IOException {
        String first;
        String second;
        try {
            first = console.readLine(label + ": ", MASK);
            second = console.readLine(label + " again: ", MASK);
        } catch (UnsupportedOperationException e) {
            console.println("This console cannot read hidden input. Use the Karaf console.");
            return null;
        }
        if (first.isEmpty()) {
            console.println("The value is empty, so nothing was stored.");
            return null;
        }
        if (!first.equals(second)) {
            console.println("The two values differ, so nothing was stored.");
            return null;
        }
        return first.toCharArray();
    }
}
