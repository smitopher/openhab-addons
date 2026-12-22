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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.io.console.Console;
import org.openhab.core.secrets.SecretService;
import org.osgi.service.component.ComponentContext;

/**
 * Tests {@link LocalConsoleCommand}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalConsoleCommandTest {

    private @TempDir @NonNullByDefault({}) Path folder;
    private final MemoryStorage storage = new MemoryStorage();
    private final SecretService secretService = mock(SecretService.class);
    private final ComponentContext componentContext = mock(ComponentContext.class);
    private final LocalConsoleCommand command = new LocalConsoleCommand(secretService);
    private @NonNullByDefault({}) LocalKeyStore store;

    /**
     * Answers prompts from a list, and records what was printed and which prompts were masked.
     */
    private static class ScriptedConsole implements Console {
        final Deque<String> answers = new ArrayDeque<>();
        final List<String> lines = new ArrayList<>();
        final List<@Nullable Character> masks = new ArrayList<>();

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
            return answers.removeFirst();
        }

        String output() {
            return String.join("\n", lines);
        }
    }

    @BeforeEach
    void setUp() {
        store = new LocalKeyStore(storage, folder);
        command.keyManager = new LocalKeyManager(store, componentContext);
    }

    private ScriptedConsole run(String line, String... answers) {
        ScriptedConsole console = new ScriptedConsole(answers);
        command.execute(line.isEmpty() ? new String[0] : line.split(" "), console);
        return console;
    }

    @Test
    void printsTheUsageForAWrongCommand() {
        for (String line : List.of("", "decrypt", "status x", "encrypt", "encrypt a:b:c", "encrypt a:b:c d e")) {
            assertTrue(run(line).output().startsWith("usage: "), line);
        }
    }

    @Test
    void statusNamesTheSettingsWithoutABackend() {
        command.keyManager = null;
        String output = run("status").output();
        assertTrue(output.contains("Secrets Platform Storage"));
        assertTrue(output.contains("NOT SECURE"));
    }

    @Test
    void statusSaysWhatToDoNext() throws Exception {
        assertTrue(run("status").output().contains("Key: none. The first"));

        LocalKey key = store.loadOrCreate();
        String output = run("status").output();
        assertTrue(output.contains("Key: " + key.id()));
        assertTrue(output.contains("not shown yet"));
        assertFalse(output.contains("NOT SECURE"));

        store.setRecoveryShown(key);
        assertTrue(run("status").output().contains("already shown"));
    }

    @Test
    void statusSaysThatAnAdministratorSealsTheKey() {
        storage.writable = false;
        assertTrue(run("status").output().contains("administrator"));
    }

    @Test
    void statusWarnsAboutTheSoftwareBackend() {
        storage.backendId = "software";
        assertTrue(run("status").output().contains("NOT SECURE"));
    }

    @Test
    void encryptsAHiddenValueAndClearsIt() throws Exception {
        char[][] seen = new char[2][];
        when(secretService.encrypt(eq("local"), any(), eq("hue:bridge:1/password"))).thenAnswer(invocation -> {
            seen[0] = invocation.getArgument(1);
            seen[1] = seen[0].clone();
            return "${ENCRYPTED:local/abc}";
        });

        ScriptedConsole console = run("encrypt hue:bridge:1 password", "correct-horse", "correct-horse");

        assertEquals("${ENCRYPTED:local/abc}", console.lines.getFirst());
        assertEquals("correct-horse", new String(seen[1]));
        assertArrayEquals(new char[13], seen[0]);
        assertEquals(Arrays.asList('*', '*'), console.masks);
        assertFalse(console.output().contains("correct-horse"));
    }

    @Test
    void refusesAnEmptyValueAndATypingError() throws Exception {
        run("encrypt hue:bridge:1 password", "");
        run("encrypt hue:bridge:1 password", "correct-horse", "correct-house");
        verify(secretService, never()).encrypt(any(), any(), any());
    }

    @Test
    void showsTheRecoveryKeyOnce() throws Exception {
        assertTrue(run("recovery").output().contains("no key yet"));
        assertEquals(0, storage.stores);

        LocalKey key = store.loadOrCreate();
        assertTrue(run("recovery").output().contains(key.toRecoveryKey()));
        ScriptedConsole second = run("recovery");
        assertTrue(second.output().contains("already shown"));
        assertFalse(second.output().contains(key.toRecoveryKey()));
    }

    @Test
    void doesNotShowTheRecoveryKeyIfItCannotRecordIt() throws Exception {
        LocalKey key = store.loadOrCreate();
        Path file = Files.writeString(folder.resolve("file"), "");
        command.keyManager = new LocalKeyManager(new LocalKeyStore(storage, file.resolve("folder")), componentContext);
        assertFalse(run("recovery").output().contains(key.toRecoveryKey()));
    }

    @Test
    void restoresAKeyOnANewHostAndRestartsTheProvider() throws Exception {
        LocalKey key = LocalKey.random();
        ScriptedConsole console = run("restore", key.toRecoveryKey());

        assertEquals(key.id(), store.load().orElseThrow().id());
        assertTrue(store.isRecoveryShown(key));
        assertEquals(Arrays.asList('*'), console.masks);
        assertFalse(console.output().contains(key.toRecoveryKey()));
        var order = inOrder(componentContext);
        order.verify(componentContext).disableComponent(LocalEncryptionProvider.COMPONENT_NAME);
        order.verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void replacesAKeyOnlyWithTheConfirmationWord() throws Exception {
        LocalKey old = store.loadOrCreate();
        LocalKey key = LocalKey.random();

        assertTrue(run("restore", key.toRecoveryKey(), "yes").output().contains("Nothing was changed"));
        assertEquals(old.id(), store.load().orElseThrow().id());
        verifyNoInteractions(componentContext);

        run("restore", key.toRecoveryKey(), "REPLACE");
        assertEquals(key.id(), store.load().orElseThrow().id());
    }

    @Test
    void asksBeforeItReplacesAKeyThatCannotBeOpened() throws Exception {
        LocalKey old = LocalKey.random();
        storage.values.put(LocalKeyStore.KEY_NAME, old.toBytes());
        storage.broken = true;

        run("restore", old.toRecoveryKey(), "no");
        assertEquals(0, storage.stores);
        run("restore", old.toRecoveryKey(), "REPLACE");
        assertEquals(old.id(), store.load().orElseThrow().id());
    }

    @Test
    void changesNothingForTheSameOrAWrongKeyOrAReadOnlyBackend() throws Exception {
        LocalKey key = store.loadOrCreate();
        run("restore", key.toRecoveryKey());
        run("restore", "wrong");
        storage.writable = false;
        assertTrue(run("restore").output().contains("administrator"));
        assertEquals(1, storage.stores);
        verifyNoInteractions(componentContext);
    }

    @Test
    void resetMakesANewKeyOnlyWithTheConfirmationWord() throws Exception {
        LocalKey old = store.loadOrCreate();
        store.setRecoveryShown(old);

        assertTrue(run("reset", "yes").output().contains("Nothing was changed"));
        assertEquals(old.id(), store.load().orElseThrow().id());
        verifyNoInteractions(componentContext);

        String output = run("reset", "RESET").output();
        LocalKey key = store.load().orElseThrow();
        assertNotEquals(old.id(), key.id());
        assertTrue(output.contains(key.id()));
        assertTrue(output.contains("until it restarts"));
        assertFalse(output.contains(key.toRecoveryKey()));
        // the new key has its own recovery key, which nobody saw yet
        assertTrue(run("recovery").output().contains(key.toRecoveryKey()));
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void resetReplacesAKeyThatCannotBeOpened() throws Exception {
        storage.values.put(LocalKeyStore.KEY_NAME, LocalKey.random().toBytes());
        storage.broken = true;
        assertTrue(run("reset", "no").output().contains("cannot open"));
        assertEquals(0, storage.stores);
        run("reset", "RESET");
        assertEquals(1, storage.stores);
        assertTrue(store.load().isPresent());
    }

    @Test
    void resetDoesNothingWithoutAKeyOrWithAReadOnlyBackend() {
        assertTrue(run("reset").output().contains("no key yet"));
        storage.writable = false;
        assertTrue(run("reset").output().contains("administrator"));
        assertEquals(0, storage.stores);
    }

    @Test
    void saysThatAConsoleCannotReadInput() {
        ScriptedConsole console = new ScriptedConsole() {
            @Override
            public String readLine(String prompt, @Nullable Character mask) {
                throw new UnsupportedOperationException();
            }
        };
        command.execute(new String[] { "encrypt", "hue:bridge:1", "password" }, console);
        assertTrue(console.output().contains("Use the Karaf console"));
    }
}
