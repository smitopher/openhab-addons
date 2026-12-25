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
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.secrets.openbao.internal.EmbeddedKeyTest.MemoryStorage;

/**
 * Tests the server configuration and the policy of embedded mode.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class EmbeddedOpenBaoTest {

    @Test
    void webUiIsServedOnlyWhenTheSettingIsOn() {
        String config = BaoProcess.configuration(Path.of("/var/lib/openhab/openbao"), 8210, true);
        assertTrue(config.contains("ui            = true"), config);
        assertTrue(config.contains("address     = \"127.0.0.1:8210\""), config);
    }

    @Test
    void startFailsIfAnotherProgramUsesAPort(@TempDir Path folder) throws Exception {
        try (ServerSocket other = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int used = other.getLocalPort();
            // the API port, and the cluster port after it
            for (int port : new int[] { used, used - 1 }) {
                BaoProcess process = new BaoProcess(folder, port, false, ServerIdentity.create());
                IOException e = assertThrows(IOException.class,
                        () -> process.start(folder.resolve("missing"), exitCode -> fail("started")));
                assertTrue(String.valueOf(e.getMessage()).startsWith("Another program uses the port "), e.getMessage());
                assertFalse(process.isRunning());
            }
        }
    }

    @Test
    void waitsForThePortOfAStoppedServer() throws Exception {
        ServerSocket other = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        int port = other.getLocalPort();
        assertThrows(IOException.class, () -> BaoProcess.requireFreePort(port, Duration.ZERO));
        CompletableFuture<Void> free = CompletableFuture.runAsync(() -> {
            try {
                BaoProcess.requireFreePort(port, Duration.ofSeconds(30));
            } catch (IOException e) {
                throw new CompletionException(e);
            }
        });
        other.close();
        free.get(60, TimeUnit.SECONDS);
    }

    @Test
    void stopsOnlyTheServerThatItLeftRunning() {
        Path config = Path.of("/userdata/openbao/config.hcl");
        Instant start = Instant.parse("2026-12-22T10:00:00Z");
        String[] own = { "server", "-config=" + config };
        assertTrue(BaoProcess.isOwnServer(info("/opt/bao", own, start.plusSeconds(3600)), config, start));
        assertFalse(BaoProcess.isOwnServer(info("/opt/bao", new String[] { "server", "-config=/etc/bao.hcl" }, start),
                config, start));
        assertFalse(BaoProcess.isOwnServer(info("/usr/bin/vim", own, start), config, start));

        // Windows does not tell the arguments of a process
        assertTrue(BaoProcess.isOwnServer(info("bao.exe", null, start.plusMillis(20)), config, start));
        assertFalse(BaoProcess.isOwnServer(info("bao.exe", null, start.plusSeconds(60)), config, start));
        assertTrue(BaoProcess.isOwnServer(info("bao.exe", null, start), config, null));
    }

    private static ProcessHandle.Info info(String command, String @Nullable [] arguments, Instant start) {
        ProcessHandle.Info info = mock(ProcessHandle.Info.class);
        when(info.command()).thenReturn(Optional.of(command));
        when(info.arguments()).thenReturn(Optional.ofNullable(arguments));
        when(info.startInstant()).thenReturn(Optional.of(start));
        return info;
    }

    @Test
    void openHabMayCreatePeopleOnlyWithThePeoplePolicy() {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        String policy = EmbeddedOpenBao.policy(OpenBaoSettings.embedded(config));
        assertTrue(policy.contains("\"token_policies\" = [[\"people\"], \"people\"]"), policy);
        String people = EmbeddedOpenBao.peoplePolicy(OpenBaoSettings.embedded(config));
        assertFalse(people.contains("decrypt"), people);
        assertFalse(people.contains("auth/"), people);
    }

    @Test
    void resetDeletesTheDataButKeepsTheProgram(@TempDir Path folder) throws Exception {
        Path program = Files.createDirectories(folder.resolve("bin").resolve("2.7.4")).resolve("bao");
        Files.writeString(program, "program");
        Files.createDirectories(folder.resolve("data").resolve("raft"));
        Files.writeString(folder.resolve("data").resolve("raft").resolve("raft.db"), "data");
        Files.writeString(folder.resolve(EmbeddedOpenBao.STATE_FILE), "state");
        Files.writeString(folder.resolve(EmbeddedOpenBao.AUDIT_FILE), "audit");

        EmbeddedOpenBao.deleteData(folder);

        assertTrue(Files.exists(program));
        assertTrue(Files.exists(folder));
        try (var files = Files.list(folder)) {
            assertEquals(List.of(folder.resolve("bin")), files.toList());
        }
    }

    @Test
    void discardsTheDataOnlyIfItsKeysWereNeverSaved(@TempDir Path folder) throws Exception {
        Path raft = Files.createDirectories(folder.resolve("data").resolve("raft")).resolve("raft.db");
        Path state = folder.resolve(EmbeddedOpenBao.STATE_FILE);
        Path marker = folder.resolve(EmbeddedOpenBao.MARKER_FILE);
        Files.writeString(raft, "data");

        // the state was deleted later: a backup of it can still open the data
        assertFalse(EmbeddedOpenBao.discardLostSetup(folder));
        assertTrue(Files.exists(raft));

        Files.writeString(marker, "");
        Files.writeString(state, "state");
        assertFalse(EmbeddedOpenBao.discardLostSetup(folder));
        assertTrue(Files.exists(raft));

        Files.delete(state);
        assertTrue(EmbeddedOpenBao.discardLostSetup(folder));
        assertFalse(Files.exists(raft));
        assertFalse(Files.exists(marker));
        assertFalse(EmbeddedOpenBao.discardLostSetup(folder.resolve("missing")));
    }

    @Test
    void serverListensOnlyOnTheLoopbackAddressWithoutWebUi() {
        String config = BaoProcess.configuration(Path.of("/var/lib/openhab/openbao"), 8210, false);
        assertTrue(config.contains("address     = \"127.0.0.1:8210\""), config);
        assertTrue(config.contains("cluster_addr  = \"https://127.0.0.1:8211\""), config);
        assertTrue(config.contains("ui            = false"), config);
        assertTrue(config.contains("path    = \"/var/lib/openhab/openbao/data\""), config);
        assertFalse(config.contains("0.0.0.0"), config);
        assertFalse(config.contains("tls_disable "), config);
        assertTrue(config.contains("= \"/var/lib/openhab/openbao/server.key\""), config);
    }

    @Test
    void policyAllowsOnlyThePrefixAndTheTransitKey() {
        OpenBaoConfiguration config = new OpenBaoConfiguration();
        String policy = EmbeddedOpenBao.policy(OpenBaoSettings.embedded(config));
        assertTrue(policy.contains("path \"secret/data/openhab/*\""), policy);
        assertTrue(policy.contains("path \"secret/metadata/openhab/*\""), policy);
        assertTrue(policy.contains("path \"transit/encrypt/openhab\""), policy);
        assertTrue(policy.contains("path \"transit/decrypt/openhab\""), policy);
        assertFalse(policy.contains("sys/"), policy);
    }

    @Test
    void keyFromOtherHardwareIsRefusedBeforeAnythingElse(@TempDir Path directory) throws Exception {
        EmbeddedKey key = EmbeddedKey.load(new MemoryStorage(true));
        EmbeddedKey otherKey = EmbeddedKey.load(new MemoryStorage(true));
        EmbeddedOpenBao.checkKey(directory, otherKey);

        key.writeFile(directory.resolve(EmbeddedOpenBao.STATE_FILE), EmbeddedOpenBao.STATE_PURPOSE,
                "{}".getBytes(StandardCharsets.UTF_8));
        EmbeddedOpenBao.checkKey(directory, key);
        EmbeddedException e = assertThrows(EmbeddedException.class,
                () -> EmbeddedOpenBao.checkKey(directory, otherKey));
        assertTrue(String.valueOf(e.getMessage()).contains("cleared TPM"), e.getMessage());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void folderIsOnlyForTheOwnerOnPosix(@TempDir Path directory) throws Exception {
        Path folder = Files.createDirectory(directory.resolve("openbao"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")));
        BaoProcess.restrictFolder(folder);
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void folderAndItsFilesAreOnlyForTheOwnerOnWindows(@TempDir Path directory) throws Exception {
        Path folder = Files.createDirectories(directory.resolve("openbao").resolve("data"));
        Path file = Files.writeString(folder.resolve("raft.db"), "data");
        BaoProcess.restrictFolder(directory.resolve("openbao"));
        for (Path path : List.of(directory.resolve("openbao"), folder, file)) {
            List<AclEntry> acl = Files.getFileAttributeView(path, AclFileAttributeView.class).getAcl();
            assertEquals(1, acl.size(), path + ": " + acl);
            assertEquals(Files.getOwner(file), acl.get(0).principal(), path.toString());
        }
    }
}
