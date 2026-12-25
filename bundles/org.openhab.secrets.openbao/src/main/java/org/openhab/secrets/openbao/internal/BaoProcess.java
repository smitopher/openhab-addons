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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Runs <code>bao server</code> for embedded mode. The server listens only on the loopback address and keeps its Raft
 * storage in the data folder, encrypted by OpenBao. It serves the web UI only if the setting is on.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class BaoProcess {

    private static final Duration STOP_WAIT = Duration.ofSeconds(10);
    private static final Duration START_TOLERANCE = Duration.ofSeconds(1);
    private static final Duration PORT_WAIT = Duration.ofSeconds(10);
    private static final String PID_FILE = "bao.pid";
    private static final String CONFIG_ARGUMENT = "-config=";
    static final String CERTIFICATE_FILE = "server.crt";
    static final String KEY_FILE = "server.key";

    private final Logger logger = LoggerFactory.getLogger(BaoProcess.class);

    private final Path directory;
    private final int port;
    private final boolean webUi;
    private final ServerIdentity identity;
    private @Nullable Process process;

    /**
     * @param directory the data folder, for example <code>userdata/openbao</code>
     * @param port the API port on 127.0.0.1. The cluster port is the next one.
     * @param webUi <code>true</code> to serve the OpenBao web UI on the API port
     * @param identity the TLS key and certificate of the server
     */
    BaoProcess(Path directory, int port, boolean webUi, ServerIdentity identity) {
        this.directory = directory;
        this.port = port;
        this.webUi = webUi;
        this.identity = identity;
    }

    /**
     * Starts the server. A server that an earlier openHAB process left running is stopped first.
     *
     * @param program the <code>bao</code> program
     * @param onExit called when the server stops, with its exit code
     * @throws IOException if the server cannot start, or if another program uses one of its ports
     */
    synchronized void start(Path program, Consumer<Integer> onExit) throws IOException, GeneralSecurityException {
        prepareFolder();
        // Windows can take a moment to release the ports of a process that ended
        Duration wait = stopLeftOver() ? PORT_WAIT : Duration.ZERO;
        requireFreePort(port, wait);
        requireFreePort(port + 1, wait);
        // after the ports are free, because a server that still runs would use the data
        if (EmbeddedOpenBao.discardLostSetup(directory)) {
            logger.info("openHAB stopped during the first start of OpenBao, so it starts again with an empty OpenBao");
        }
        Files.createDirectories(directory.resolve(EmbeddedOpenBao.DATA_FOLDER));
        Path config = configFile();
        Files.writeString(config, configuration(directory, port, webUi), StandardCharsets.UTF_8);

        identity.writeCertificate(directory.resolve(CERTIFICATE_FILE));
        identity.writeKey(directory.resolve(KEY_FILE));

        ProcessBuilder builder = new ProcessBuilder(program.toString(), "server", CONFIG_ARGUMENT + config);
        builder.directory(directory.toFile());
        builder.redirectErrorStream(true);
        removeVariables(builder.environment().keySet());
        Process started = builder.start();
        process = started;
        Files.writeString(directory.resolve(PID_FILE), pidFileContent(started.toHandle()), StandardCharsets.US_ASCII);
        // a blocking read for the lifetime of the server, which would hold a thread of a shared pool
        Thread output = new Thread(() -> logOutput(started), "OH-openbao-output");
        output.setDaemon(true);
        output.start();
        started.onExit().thenAccept(exited -> onExit.accept(exited.exitValue()));
        logger.debug("Started OpenBao with PID {} on 127.0.0.1:{}", started.pid(), port);
    }

    /**
     * Removes the variables that the server must not get: BAO_ variables could change its settings, and the master
     * password of the built-in encryption of openHAB is not for another process.
     */
    static void removeVariables(Set<String> names) {
        names.removeIf(name -> name.startsWith("BAO_") || name.startsWith("VAULT_")
                || "OPENHAB_SECRETS_PASSWORD".equals(name));
    }

    /**
     * Creates the data folder, which only the account that runs openHAB can open. This must happen before a program is
     * downloaded into it, so that no other account can change the program.
     */
    void prepareFolder() throws IOException {
        Files.createDirectories(directory);
        restrictFolder(directory);
    }

    private Path configFile() {
        return directory.resolve("config.hcl");
    }

    /**
     * Stops the server and waits for it.
     */
    void stop() {
        Process running;
        synchronized (this) {
            running = process;
            process = null;
        }
        if (running != null) {
            stop(running.toHandle());
        }
        try {
            Files.deleteIfExists(directory.resolve(PID_FILE));
        } catch (IOException e) {
            logger.debug("Cannot delete the PID file of OpenBao: {}", e.getMessage());
        }
        deleteKeyFile();
    }

    /**
     * Deletes the file with the private TLS key. OpenBao reads it only at its start.
     */
    void deleteKeyFile() {
        try {
            Files.deleteIfExists(directory.resolve(KEY_FILE));
        } catch (IOException e) {
            logger.warn("Cannot delete the private TLS key of the embedded OpenBao server: {}", e.getMessage());
        }
    }

    synchronized boolean isRunning() {
        Process running = process;
        return running != null && running.isAlive();
    }

    static String configuration(Path directory, int port, boolean webUi) {
        return """
                storage "raft" {
                  path    = "%s"
                  node_id = "openhab"
                }

                listener "tcp" {
                  address     = "127.0.0.1:%d"
                  tls_cert_file            = "%s"
                  tls_key_file             = "%s"
                  tls_min_version          = "tls13"
                  tls_disable_client_certs = true
                }

                api_addr      = "https://127.0.0.1:%d"
                cluster_addr  = "https://127.0.0.1:%d"
                disable_mlock = true
                ui            = %b

                # OpenBao refuses every request while it cannot write the audit log, so the log stays in the data folder
                audit "file" "file" {
                  options {
                    file_path = "%s"
                    mode      = "0600"
                  }
                }
                """.formatted(hclString(directory.resolve(EmbeddedOpenBao.DATA_FOLDER)), port,
                hclString(directory.resolve(CERTIFICATE_FILE)), hclString(directory.resolve(KEY_FILE)), port, port + 1,
                webUi, hclString(directory.resolve(EmbeddedOpenBao.AUDIT_FILE)));
    }

    // HCL takes forward slashes on Windows too, and a backslash would start an escape
    private static String hclString(Path path) {
        return path.toAbsolutePath().toString().replace('\\', '/').replace("\"", "\\\"");
    }

    /**
     * The start fails if another program uses the port, which can be the OpenBao server of another openHAB on this
     * host.
     * TLS already keeps the unseal key from that program, but its error would not name the port.
     */
    static void requireFreePort(int port, Duration wait) throws IOException {
        long end = System.nanoTime() + wait.toNanos();
        while (true) {
            try (ServerSocket socket = new ServerSocket(port, 1, InetAddress.getByName("127.0.0.1"))) {
                return;
            } catch (IOException e) {
                if (System.nanoTime() < end && sleep()) {
                    continue;
                }
                throw new IOException("Another program uses the port " + port
                        + " on 127.0.0.1, for example a second openHAB on this host. Stop it, or choose another port in the"
                        + " settings of the add-on.", e);
            }
        }
    }

    /**
     * @return <code>false</code> if the thread was interrupted
     */
    private static boolean sleep() {
        try {
            Thread.sleep(100);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /**
     * @return <code>true</code> if a server was stopped
     */
    private boolean stopLeftOver() throws IOException {
        Path pidFile = directory.resolve(PID_FILE);
        if (!Files.exists(pidFile)) {
            return false;
        }
        long pid;
        @Nullable
        Instant start;
        try {
            // older versions of the add-on wrote only the PID
            String[] parts = Files.readString(pidFile, StandardCharsets.US_ASCII).trim().split(" ");
            pid = Long.parseLong(parts[0]);
            start = parts.length > 1 ? Instant.ofEpochMilli(Long.parseLong(parts[1])) : null;
        } catch (NumberFormatException e) {
            Files.delete(pidFile);
            return false;
        }
        Optional<ProcessHandle> handle = ProcessHandle.of(pid);
        boolean stopped = false;
        // a PID can be reused, also by the OpenBao server of another program
        if (handle.isPresent() && handle.get().isAlive() && isOwnServer(handle.get().info(), configFile(), start)) {
            logger.info("Stopping the OpenBao server with PID {} that an earlier start left running", pid);
            stop(handle.get());
            stopped = true;
        }
        Files.delete(pidFile);
        return stopped;
    }

    private static String pidFileContent(ProcessHandle handle) {
        return handle.pid() + handle.info().startInstant().map(start -> " " + start.toEpochMilli()).orElse("");
    }

    /**
     * Checks whether a process is the server that an earlier start of this add-on left running.
     *
     * @param config the configuration file of the server
     * @param start the recorded start time, or <code>null</code> if it is not known
     */
    static boolean isOwnServer(ProcessHandle.Info info, Path config, @Nullable Instant start) {
        if (!isBao(info)) {
            return false;
        }
        Optional<String[]> arguments = info.arguments();
        if (arguments.isPresent()) {
            return List.of(arguments.get()).contains(CONFIG_ARGUMENT + config);
        }
        // Windows does not tell the arguments. Linux does, and there the start time moves when the clock is set.
        Instant actual = info.startInstant().orElse(null);
        return start == null || actual == null || Duration.between(start, actual).abs().compareTo(START_TOLERANCE) <= 0;
    }

    private static boolean isBao(ProcessHandle.Info info) {
        Optional<String> command = info.command();
        if (command.isEmpty()) {
            return false;
        }
        Path name = Path.of(command.get()).getFileName();
        return name != null && name.toString().startsWith("bao");
    }

    private void stop(ProcessHandle handle) {
        handle.destroy();
        try {
            handle.onExit().get(STOP_WAIT.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            handle.destroyForcibly();
        } catch (Exception e) {
            logger.debug("OpenBao did not stop within {} seconds, so it is killed", STOP_WAIT.toSeconds());
            handle.destroyForcibly();
        }
    }

    private void logOutput(Process started) {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(started.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                logger.debug("bao: {}", line);
            }
        } catch (IOException e) {
            logger.debug("The output of OpenBao ended: {}", e.getMessage());
        }
    }

    /**
     * Gives only the account that runs openHAB access to the folder, like <code>rwx------</code>.
     */
    static void restrictFolder(Path folder) throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
            return;
        }
        if (!Files.getFileStore(folder).supportsFileAttributeView(AclFileAttributeView.class)) {
            return;
        }
        // Windows: the folder inherits the ACL of userdata, which often lets every user read it. A new file has the
        // default owner of the account that runs openHAB, which can differ from the owner of the folder.
        Path probe = Files.createTempFile(folder, ".", ".tmp");
        UserPrincipal owner;
        try {
            owner = Files.getOwner(probe);
        } finally {
            Files.delete(probe);
        }
        // Windows does not pass a new ACL of a folder to the files that already exist in it
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : (Iterable<Path>) paths::iterator) {
                restrictToOwner(path, owner);
            }
        }
    }

    private static void restrictToOwner(Path path, UserPrincipal owner) throws IOException {
        AclEntry.Builder entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class));
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            entry.setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT);
        }
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        view.setAcl(List.of(entry.build()));
    }
}
