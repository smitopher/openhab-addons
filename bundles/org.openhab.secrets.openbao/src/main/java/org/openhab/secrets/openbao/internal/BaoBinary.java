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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Finds the <code>bao</code> program for embedded mode: the configured path, then <code>bao</code> on the
 * <code>PATH</code>, then a pinned OpenBao release that the add-on downloads.
 * <p>
 * The add-on checks a download against a SHA-256 hash that is part of the add-on, and refuses it if the hash differs.
 * It records the hash of the extracted program in a sealed file and checks the program at every start, so a changed
 * program is downloaded again. The add-on does not check a program that the user installed.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class BaoBinary {

    static final String VERSION = "2.7.4";

    // From checksums.txt of the release, whose signature was checked against the OpenBao key
    // 66D1 5FDD 8728 7219 C8E1 5478 D200 CD70 2853 E6D0
    static final Map<String, String> ARCHIVE_SHA256 = Map.of( //
            "linux_amd64", "07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4", //
            "linux_arm64", "983ce6e4c9bc431d2f8767f72286bb4989859c3526ecc30c529d2c36a7c098b8", //
            "linux_armv6", "eb53d65f338fc263e6e25cc34a1907a96614ab4a5143067aedb9f183017ba630", //
            "darwin_amd64", "e2a123f91a24b9c068ad5709c3fc5f81b716190a7129b7ec3497a55fc746115e", //
            "darwin_arm64", "b6eeaff4e61f884b497ce7eaf5324e9689747b93f5138dac9f53fdc915859791", //
            "windows_amd64", "4d3b5085cc53e2323ff665d2146ed2920957abaec5150a7e641ca5153e768b96", //
            "windows_arm64", "bf3b7ab9626a1a07fd3c45a9a7b75517991f2a3ebecc893fbff3decd4b98ce58");

    private static final String DOWNLOAD_BASE = "https://github.com/openbao/openbao/releases/download/v" + VERSION
            + "/";
    private static final String HASH_PURPOSE = "hash of the bao program";
    private static final String HASH_FILE = "bao.sha256.sealed";
    private static final int TAR_BLOCK = 512;

    /**
     * Downloads a file.
     */
    @FunctionalInterface
    interface Downloader {
        void download(URI uri, Path target) throws IOException;
    }

    private final Logger logger = LoggerFactory.getLogger(BaoBinary.class);

    private final Path directory;
    private final Downloader downloader;
    private final String platform;
    private final Map<String, String> archiveHashes;

    /**
     * @param directory the folder for a downloaded program
     * @param downloader downloads a release
     * @param platform the platform, for example <code>linux_arm64</code>, as {@link #platform(String, String)} gives
     *            it
     */
    /**
     * Seals the recorded hash of the downloaded program again with a new key, after a reset replaced the key of
     * embedded mode. A hash that the old key cannot open is deleted, so the add-on downloads the program again.
     *
     * @param directory the folder of the downloaded programs, as for the constructor
     */
    static void reseal(Path directory, EmbeddedKey oldKey, EmbeddedKey newKey) throws IOException {
        Path hashFile = directory.resolve(VERSION).resolve(HASH_FILE);
        if (!Files.exists(hashFile)) {
            return;
        }
        Optional<byte[]> hash;
        try {
            hash = oldKey.readFile(hashFile, HASH_PURPOSE);
        } catch (EmbeddedException e) {
            Files.delete(hashFile);
            return;
        }
        if (hash.isEmpty()) {
            return;
        }
        try {
            newKey.writeFile(hashFile, HASH_PURPOSE, hash.get());
        } catch (EmbeddedException e) {
            Files.delete(hashFile);
        } finally {
            Arrays.fill(hash.get(), (byte) 0);
        }
    }

    BaoBinary(Path directory, Downloader downloader, String platform) {
        this(directory, downloader, platform, ARCHIVE_SHA256);
    }

    /**
     * @param archiveHashes the SHA-256 hash of the release archive for each platform
     */
    BaoBinary(Path directory, Downloader downloader, String platform, Map<String, String> archiveHashes) {
        this.directory = directory;
        this.downloader = downloader;
        this.platform = platform;
        this.archiveHashes = archiveHashes;
    }

    /**
     * Finds or downloads the program.
     *
     * @param configuredPath the setting <code>baoPath</code>, or an empty string
     * @param pathVariable the value of <code>PATH</code>, or <code>null</code>
     * @param key the key that seals the hash of a downloaded program
     * @return the program
     */
    Path resolve(String configuredPath, @Nullable String pathVariable, EmbeddedKey key)
            throws EmbeddedException, IOException {
        if (!configuredPath.isBlank()) {
            Path configured = Path.of(configuredPath.trim());
            if (!Files.isRegularFile(configured) || !Files.isExecutable(configured)) {
                throw new EmbeddedException(
                        "The setting 'baoPath' names '" + configured + "', which is not an executable file.");
            }
            logger.debug("Using the configured OpenBao program {}", configured);
            return configured;
        }
        Optional<Path> installed = findOnPath(pathVariable, executableName());
        if (installed.isPresent()) {
            logger.debug("Using the OpenBao program {} from the PATH", installed.get());
            return installed.get();
        }
        return downloaded(key);
    }

    private Path downloaded(EmbeddedKey key) throws EmbeddedException, IOException {
        String expected = archiveHashes.get(platform);
        if (expected == null) {
            throw new EmbeddedException("OpenBao has no release for the platform '" + platform
                    + "'. Install bao, and enter its path in the setting 'baoPath'.");
        }
        Path program = directory.resolve(VERSION).resolve(executableName());
        Path hashFile = directory.resolve(VERSION).resolve(HASH_FILE);
        Optional<byte[]> recorded;
        try {
            recorded = key.readFile(hashFile, HASH_PURPOSE);
        } catch (EmbeddedException e) {
            logger.debug("Downloading OpenBao again, because the recorded hash cannot be read: {}", e.getMessage());
            recorded = Optional.empty();
        }
        if (recorded.isPresent() && Files.isRegularFile(program)) {
            String hash = new String(recorded.get(), StandardCharsets.US_ASCII);
            if (hash.equals(sha256(program))) {
                return program;
            }
            logger.warn("The downloaded OpenBao program {} changed, so the add-on downloads it again", program);
        }

        Files.createDirectories(program.getParent());
        String archiveName = "openbao_" + VERSION + "_" + platform
                + (platform.startsWith("windows") ? ".zip" : ".tar.gz");
        Path archive = directory.resolve(archiveName + ".download");
        logger.info("Downloading OpenBao {} for {}", VERSION, platform);
        try {
            downloader.download(URI.create(DOWNLOAD_BASE + archiveName), archive);
            String actual = sha256(archive);
            if (!actual.equals(expected)) {
                throw new EmbeddedException("The download of " + archiveName + " has the SHA-256 hash " + actual
                        + " instead of " + expected + ", so the add-on refuses it.");
            }
            Path extracted = program.resolveSibling(program.getFileName() + ".new");
            Files.deleteIfExists(extracted);
            try (InputStream in = Files.newInputStream(archive)) {
                if (archiveName.endsWith(".zip")) {
                    extractFromZip(in, executableName(), extracted);
                } else {
                    extractFromTarGz(in, executableName(), extracted);
                }
            }
            makeExecutable(extracted);
            Files.move(extracted, program, StandardCopyOption.REPLACE_EXISTING);
            key.writeFile(hashFile, HASH_PURPOSE, sha256(program).getBytes(StandardCharsets.US_ASCII));
            logger.info("OpenBao {} is in {}", VERSION, program);
            return program;
        } finally {
            Files.deleteIfExists(archive);
        }
    }

    private String executableName() {
        return platform.startsWith("windows") ? "bao.exe" : "bao";
    }

    /**
     * @param osName the system property <code>os.name</code>
     * @param osArch the system property <code>os.arch</code>
     * @return the platform name of the OpenBao releases, for example <code>linux_arm64</code>
     */
    static String platform(String osName, String osArch) {
        String name = osName.toLowerCase(Locale.ROOT);
        String os = name.startsWith("windows") ? "windows"
                : name.startsWith("mac") || name.startsWith("darwin") ? "darwin" : name.replace(' ', '_');
        String arch = switch (osArch.toLowerCase(Locale.ROOT)) {
            case "amd64", "x86_64" -> "amd64";
            case "aarch64", "arm64" -> "arm64";
            // a 32-bit Raspberry Pi OS reports arm; the armv6 release runs on every 32-bit Raspberry Pi
            case "arm", "armv7l", "armv6l" -> "armv6";
            default -> osArch.toLowerCase(Locale.ROOT);
        };
        return os + "_" + arch;
    }

    static Optional<Path> findOnPath(@Nullable String pathVariable, String executableName) {
        if (pathVariable == null) {
            return Optional.empty();
        }
        for (String entry : pathVariable.split(File.pathSeparator)) {
            if (entry.isBlank()) {
                continue;
            }
            Path candidate;
            try {
                candidate = Path.of(entry).resolve(executableName);
            } catch (RuntimeException e) {
                continue;
            }
            if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                return Optional.of(candidate);
            }
        }
        return Optional.empty();
    }

    static String sha256(Path file) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Java has no SHA-256", e);
        }
        try (InputStream in = new DigestInputStream(Files.newInputStream(file), digest)) {
            in.transferTo(OutputStream.nullOutputStream());
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /**
     * Extracts a file from the top level of a gzip-compressed tar archive.
     *
     * @throws EmbeddedException if the archive has no such file
     */
    static void extractFromTarGz(InputStream archive, String name, Path target) throws EmbeddedException, IOException {
        try (InputStream in = new GZIPInputStream(archive)) {
            byte[] header = new byte[TAR_BLOCK];
            while (in.readNBytes(header, 0, TAR_BLOCK) == TAR_BLOCK) {
                String entryName = text(header, 0, 100);
                if (entryName.isEmpty()) {
                    break;
                }
                String prefix = text(header, 345, 155);
                if (!prefix.isEmpty()) {
                    entryName = prefix + "/" + entryName;
                }
                long size = octal(header, 124, 12);
                char type = (char) header[156];
                if (stripDotSlash(entryName).equals(name) && (type == '0' || type == '\0')) {
                    try (OutputStream out = Files.newOutputStream(target)) {
                        copy(in, out, size);
                    }
                    return;
                }
                long padded = (size + TAR_BLOCK - 1) / TAR_BLOCK * TAR_BLOCK;
                in.skipNBytes(padded);
            }
        }
        throw new EmbeddedException("The OpenBao archive holds no file '" + name + "'.");
    }

    /**
     * Extracts a file from the top level of a zip archive.
     *
     * @throws EmbeddedException if the archive has no such file
     */
    static void extractFromZip(InputStream archive, String name, Path target) throws EmbeddedException, IOException {
        try (ZipInputStream in = new ZipInputStream(archive)) {
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                if (!entry.isDirectory() && stripDotSlash(entry.getName()).equals(name)) {
                    Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
                    return;
                }
            }
        }
        throw new EmbeddedException("The OpenBao archive holds no file '" + name + "'.");
    }

    private static void copy(InputStream in, OutputStream out, long size) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        long remaining = size;
        while (remaining > 0) {
            int read = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (read < 0) {
                throw new IOException("The OpenBao archive ends inside a file");
            }
            out.write(buffer, 0, read);
            remaining -= read;
        }
    }

    private static String stripDotSlash(String name) {
        return name.startsWith("./") ? name.substring(2) : name;
    }

    private static String text(byte[] header, int offset, int length) {
        int end = offset;
        while (end < offset + length && header[end] != 0) {
            end++;
        }
        return new String(header, offset, end - offset, StandardCharsets.UTF_8);
    }

    private static long octal(byte[] header, int offset, int length) throws IOException {
        String value = text(header, offset, length).trim();
        try {
            return value.isEmpty() ? 0 : Long.parseLong(value, 8);
        } catch (NumberFormatException e) {
            throw new IOException("The OpenBao archive has a damaged header");
        }
    }

    private static void makeExecutable(Path file) throws IOException {
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwx------"));
        } catch (UnsupportedOperationException e) {
            // Windows runs any .exe file
        }
    }
}
