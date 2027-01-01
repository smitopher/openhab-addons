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
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.openhab.core.io.console.Console;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.SecretInfo;

/**
 * Tests {@link OpenBaoConsoleCommand}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class OpenBaoConsoleCommandTest {

    private final OpenBaoProvider provider = mock(OpenBaoProvider.class);
    private final OpenBaoConsoleCommand command = new OpenBaoConsoleCommand(provider);

    /**
     * Answers prompts from a list, and records what was printed and which prompts were masked.
     */
    private static class ScriptedConsole implements Console {
        final Deque<String> answers = new ArrayDeque<>();
        final List<String> lines = new ArrayList<>();
        final List<@Nullable Character> masks = new ArrayList<>();
        final List<String> prompts = new ArrayList<>();

        ScriptedConsole(String... answers) {
            this.answers.addAll(List.of(answers));
        }

        @Override
        public void print(String s) {
            lines.add(s);
        }

        @Override
        public void println(String s) {
            lines.add(s);
        }

        @Override
        public void printUsage(String s) {
            lines.add("usage: " + s);
        }

        @Override
        public String readLine(String prompt, @Nullable Character mask) {
            masks.add(mask);
            prompts.add(prompt);
            return answers.removeFirst();
        }

        String output() {
            return String.join("\n", lines);
        }
    }

    @Test
    void resetRunsOnlyAfterTheTypedWord() throws Exception {
        for (String answer : new String[] { "", "reset", "yes", "RESE" }) {
            ScriptedConsole console = new ScriptedConsole(answer);
            command.execute(new String[] { "reset" }, console);
            assertTrue(console.output().contains("Nothing was deleted"), console.output());
        }
        verify(provider, never()).reset();

        ScriptedConsole console = new ScriptedConsole("RESET");
        command.execute(new String[] { "reset" }, console);

        verify(provider).reset();
        assertTrue(console.output().contains("EVERY secret"), console.output());
        assertEquals(java.util.Arrays.asList((Character) null), console.masks);
    }

    @Test
    void userSetsAPasswordWithHiddenInput() throws Exception {
        ScriptedConsole console = new ScriptedConsole("correct-horse", "correct-horse");
        command.execute(new String[] { "user", "alice" }, console);
        verify(provider).setUserPassword(eq("alice"), any(char[].class));
        assertEquals(List.of("Password: ", "Password again: "), console.prompts);
        assertEquals(List.of('*', '*'), console.masks);
        assertFalse(console.output().contains("correct-horse"));

        ScriptedConsole invalid = new ScriptedConsole();
        command.execute(new String[] { "user", "Alice Smith" }, invalid);
        assertTrue(invalid.masks.isEmpty());
        verify(provider, never()).setUserPassword(eq("Alice Smith"), any(char[].class));
    }

    @Test
    void putStoresAMatchingValueWithHiddenInput() throws Exception {
        ScriptedConsole console = new ScriptedConsole("hunter2", "hunter2");
        command.execute(new String[] { "put", "home/router#password" }, console);
        verify(provider).putField(eq("home/router#password"), any(char[].class));
        assertEquals(List.of('*', '*'), console.masks);
        assertTrue(console.output().contains("${SECRET:openbao/home/router#password}"), console.output());
        assertFalse(console.output().contains("hunter2"));
    }

    @Test
    void putRefusesDifferentOrEmptyValues() throws Exception {
        ScriptedConsole different = new ScriptedConsole("hunter2", "hunter3");
        command.execute(new String[] { "put", "router" }, different);
        ScriptedConsole empty = new ScriptedConsole("", "");
        command.execute(new String[] { "put", "router" }, empty);
        verify(provider, never()).putField(anyString(), any(char[].class));
        assertTrue(different.output().contains("differ"), different.output());
        assertTrue(empty.output().contains("empty"), empty.output());
    }

    @Test
    void putRefusesAnInvalidNameBeforeAskingForTheValue() throws Exception {
        ScriptedConsole console = new ScriptedConsole();
        command.execute(new String[] { "put", "../router" }, console);
        assertTrue(console.masks.isEmpty());
        verify(provider, never()).putField(anyString(), any(char[].class));
    }

    @Test
    void encryptBindsTheValueToTheParameter() throws Exception {
        when(provider.encrypt(any(char[].class), eq("hue:bridge:1/password")))
                .thenReturn(new Ciphertext("vault:v1:abc"));
        ScriptedConsole console = new ScriptedConsole("pin", "pin");
        command.execute(new String[] { "encrypt", "hue:bridge:1", "password" }, console);
        assertTrue(console.output().contains("${ENCRYPTED:openbao/vault:v1:abc}"), console.output());
    }

    @Test
    void listShowsNamesOnly() throws Exception {
        when(provider.list()).thenReturn(List.of(new SecretInfo("router", Instant.parse("2026-12-20T10:00:00Z")),
                new SecretInfo("alarm", null)));
        ScriptedConsole console = new ScriptedConsole();
        command.execute(new String[] { "list" }, console);
        assertEquals(List.of("alarm", "router  (changed 2026-12-20T10:00:00Z)"), console.lines);
    }

    @Test
    void recoveryKeyIsShownOnce() throws Exception {
        when(provider.takeRecoveryKey()).thenReturn(Optional.of("cmVjb3Zlcnk=")).thenReturn(Optional.empty());
        ScriptedConsole first = new ScriptedConsole();
        command.execute(new String[] { "recovery" }, first);
        assertTrue(first.output().contains("cmVjb3Zlcnk="), first.output());
        ScriptedConsole second = new ScriptedConsole();
        command.execute(new String[] { "recovery" }, second);
        assertFalse(second.output().contains("cmVjb3Zlcnk="));
        assertTrue(second.output().contains("already shown"), second.output());
    }

    @Test
    void errorsArePrintedAndWrongArgumentsShowTheUsage() throws Exception {
        when(provider.takeRecoveryKey())
                .thenThrow(new EmbeddedException("The OpenBao add-on does not run in embedded mode."));
        ScriptedConsole console = new ScriptedConsole();
        command.execute(new String[] { "recovery" }, console);
        assertEquals(List.of("The OpenBao add-on does not run in embedded mode."), console.lines);
        ScriptedConsole usage = new ScriptedConsole();
        command.execute(new String[] { "put" }, usage);
        assertTrue(usage.output().startsWith("usage: "), usage.output());
    }
}
