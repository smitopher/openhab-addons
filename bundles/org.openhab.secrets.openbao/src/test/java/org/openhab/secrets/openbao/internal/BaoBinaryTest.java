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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Tests {@link BaoBinary}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class BaoBinaryTest {

    private static final byte[] PROGRAM = "#!/bin/sh\necho bao\n".getBytes(StandardCharsets.US_ASCII);

    private @TempDir @NonNullByDefault({}) Path folder;
    private final EmbeddedKey key = new EmbeddedKey(new byte[EmbeddedKey.KEY_SIZE]);

    @ParameterizedTest
    @CsvSource({ "Linux,amd64,linux_amd64", "Linux,aarch64,linux_arm64", "Linux,arm,linux_armv6",
            "Mac OS X,aarch64,darwin_arm64", "Mac OS X,x86_64,darwin_amd64", "Windows 11,amd64,windows_amd64",
            "FreeBSD,amd64,freebsd_amd64" })
    void platformNamesMatchTheReleases(String osName, String osArch, String expected) {
        assertEquals(expected, BaoBinary.platform(osName, osArch));
    }

    @Test
    void everyPinnedPlatformHasAHash() {
        for (String platform : List.of("linux_amd64", "linux_arm64", "linux_armv6", "darwin_arm64", "windows_amd64")) {
            assertTrue(BaoBinary.ARCHIVE_SHA256.get(platform) instanceof String hash && hash.matches("[0-9a-f]{64}"),
                    platform);
        }
    }

    // a ustar header with the fields that the extractor reads: name, size and type
    private static byte[] tarGz(String... nameAndContent) throws IOException {
        ByteArrayOutputStream tar = new ByteArrayOutputStream();
        for (int i = 0; i < nameAndContent.length; i += 2) {
            byte[] content = nameAndContent[i + 1].getBytes(StandardCharsets.US_ASCII);
            byte[] header = new byte[512];
            byte[] name = nameAndContent[i].getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(name, 0, header, 0, name.length);
            byte[] size = String.format("%011o", content.length).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(size, 0, header, 124, size.length);
            header[156] = '0';
            tar.write(header);
            tar.write(content);
            tar.write(new byte[(512 - content.length % 512) % 512]);
        }
        tar.write(new byte[1024]);
        ByteArrayOutputStream gz = new ByteArrayOutputStream();
        try (GZIPOutputStream out = new GZIPOutputStream(gz)) {
            out.write(tar.toByteArray());
        }
        return gz.toByteArray();
    }

    private static byte[] zip(String name, byte[] content) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream out = new ZipOutputStream(bytes)) {
            out.putNextEntry(new ZipEntry("LICENSE"));
            out.write(new byte[700]);
            out.putNextEntry(new ZipEntry(name));
            out.write(content);
        }
        return bytes.toByteArray();
    }

    @Test
    void tarExtractionSkipsOtherFiles() throws Exception {
        Path target = folder.resolve("bao");
        BaoBinary.extractFromTarGz(new ByteArrayInputStream(tarGz("LICENSE", "x".repeat(700), "bao",
                new String(PROGRAM, StandardCharsets.US_ASCII), "README.md", "readme")), "bao", target);
        assertArrayEquals(PROGRAM, Files.readAllBytes(target));
    }

    @Test
    void archiveWithoutTheProgramIsRefused() throws Exception {
        assertThrows(EmbeddedException.class, () -> BaoBinary
                .extractFromTarGz(new ByteArrayInputStream(tarGz("LICENSE", "x")), "bao", folder.resolve("bao")));
        assertThrows(EmbeddedException.class,
                () -> BaoBinary.extractFromZip(new ByteArrayInputStream(zip("other.exe", PROGRAM)), "bao.exe",
                        folder.resolve("bao.exe")));
    }

    @Test
    void zipExtraction() throws Exception {
        Path target = folder.resolve("bao.exe");
        BaoBinary.extractFromZip(new ByteArrayInputStream(zip("bao.exe", PROGRAM)), "bao.exe", target);
        assertArrayEquals(PROGRAM, Files.readAllBytes(target));
    }

    @Test
    void configuredPathMustBeExecutable() throws Exception {
        Path file = Files.writeString(folder.resolve("notbao.txt"), "x");
        BaoBinary binary = new BaoBinary(folder, (uri, target) -> fail("no download"), "linux_amd64");
        assertThrows(EmbeddedException.class, () -> binary.resolve(file.toString(), null, key));
        assertThrows(EmbeddedException.class, () -> binary.resolve(folder.resolve("missing").toString(), null, key));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void programOnThePathIsUsedBeforeADownload() throws Exception {
        Path bin = Files.createDirectories(folder.resolve("bin"));
        Path bao = Files.write(bin.resolve("bao"), PROGRAM);
        assertTrue(bao.toFile().setExecutable(true));
        BaoBinary binary = new BaoBinary(folder.resolve("data"), (uri, target) -> fail("no download"), "linux_amd64");
        assertEquals(bao, binary.resolve("", "/nonexistent" + File.pathSeparator + bin, key));
    }

    @Test
    void downloadIsCheckedAndKeptUntilItChanges() throws Exception {
        byte[] archive = tarGz("bao", new String(PROGRAM, StandardCharsets.US_ASCII));
        Path archiveFile = Files.write(folder.resolve("archive"), archive);
        List<URI> downloads = new ArrayList<>();
        BaoBinary.Downloader downloader = (uri, target) -> {
            downloads.add(uri);
            Files.write(target, archive);
        };
        Path data = folder.resolve("data");
        BaoBinary binary = new BaoBinary(data, downloader, "linux_amd64",
                Map.of("linux_amd64", BaoBinary.sha256(archiveFile)));

        Path program = binary.resolve("", null, key);
        assertArrayEquals(PROGRAM, Files.readAllBytes(program));
        assertEquals(List.of(URI.create("https://github.com/openbao/openbao/releases/download/v" + BaoBinary.VERSION
                + "/openbao_" + BaoBinary.VERSION + "_linux_amd64.tar.gz")), downloads);
        assertEquals(1, Files.list(data).count(), "the archive is deleted");

        assertEquals(program, binary.resolve("", null, key));
        assertEquals(1, downloads.size(), "an unchanged program is not downloaded again");

        Files.write(program, "changed".getBytes(StandardCharsets.US_ASCII));
        assertArrayEquals(PROGRAM, Files.readAllBytes(binary.resolve("", null, key)));
        assertEquals(2, downloads.size(), "a changed program is downloaded again");
    }

    @Test
    void downloadWithAnotherHashIsRefused() throws Exception {
        byte[] archive = tarGz("bao", "evil");
        BaoBinary binary = new BaoBinary(folder, (uri, target) -> Files.write(target, archive), "linux_amd64");
        EmbeddedException e = assertThrows(EmbeddedException.class, () -> binary.resolve("", null, key));
        assertTrue(String.valueOf(e.getMessage()).contains("refuses"), e.getMessage());
        try (var files = Files.walk(folder)) {
            assertTrue(files.noneMatch(path -> path.getFileName().toString().startsWith("bao")),
                    "nothing of the download is left");
        }
    }

    @Test
    void platformWithoutReleaseIsRefused() {
        BaoBinary binary = new BaoBinary(folder, (uri, target) -> fail("no download"), "freebsd_amd64");
        EmbeddedException e = assertThrows(EmbeddedException.class, () -> binary.resolve("", null, key));
        assertTrue(String.valueOf(e.getMessage()).contains("baoPath"), e.getMessage());
    }

    @Test
    void hashOfAFile() throws Exception {
        Path file = Files.write(folder.resolve("abc"), "abc".getBytes(StandardCharsets.US_ASCII));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", BaoBinary.sha256(file));
    }
}
