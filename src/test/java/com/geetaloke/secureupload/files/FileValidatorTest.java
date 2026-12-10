package com.geetaloke.secureupload.files;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Threat model T1, T2, D1: what may be uploaded. */
class FileValidatorTest {

    private final FileValidator validator = new FileValidator(1024);
    private static final byte[] PDF = "%PDF-1.7 rest of file".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0};
    private static final byte[] WINDOWS_EXE = {'M', 'Z', (byte) 0x90, 0, 3, 0};

    @Test
    void acceptsRealFilesOfAllowedTypes() {
        assertThat(validator.validate("report.PDF", PDF)).isEqualTo(FileType.PDF);
        assertThat(validator.validate("chart.png", PNG)).isEqualTo(FileType.PNG);
        assertThat(validator.validate("notes.txt", "héllo".getBytes(StandardCharsets.UTF_8))).isEqualTo(FileType.TEXT);
    }

    @Test
    void rejectsExtensionsNotOnTheAllowlist() {
        assertThatThrownBy(() -> validator.validate("setup.exe", WINDOWS_EXE)).hasMessageContaining("not allowed");
        assertThatThrownBy(() -> validator.validate("page.html", "<html>".getBytes())).hasMessageContaining("not allowed");
        assertThatThrownBy(() -> validator.validate("noextension", PDF)).hasMessageContaining("not allowed");
    }

    @Test
    void doubleExtensionIsJudgedByTheLastOne() {
        assertThatThrownBy(() -> validator.validate("invoice.pdf.exe", WINDOWS_EXE)).hasMessageContaining("not allowed");
    }

    @Test
    void rejectsAProgramRenamedToPdf() {
        assertThatThrownBy(() -> validator.validate("invoice.pdf", WINDOWS_EXE)).hasMessageContaining("does not match");
    }

    @Test
    void rejectsBinaryOrInvalidTextFiles() {
        assertThatThrownBy(() -> validator.validate("a.txt", new byte[]{'h', 0, 'i'})).hasMessageContaining("UTF-8");
        assertThatThrownBy(() -> validator.validate("a.txt", new byte[]{(byte) 0xC3, (byte) 0x28})).hasMessageContaining("UTF-8");
    }

    @Test
    void rejectsEmptyAndOversizedFiles() {
        assertThatThrownBy(() -> validator.validate("a.pdf", new byte[0])).hasMessageContaining("empty");
        byte[] big = new byte[2048];
        System.arraycopy(PDF, 0, big, 0, PDF.length);
        assertThatThrownBy(() -> validator.validate("a.pdf", big)).hasMessageContaining("larger");
    }

    @Test
    void displayNameCannotCarryAPathOrHeaderTricks() {
        assertThat(FileValidator.safeDisplayName("../../etc/passwd.txt")).isEqualTo("passwd.txt");
        assertThat(FileValidator.safeDisplayName("C:\\Windows\\win.ini")).isEqualTo("win.ini");
        assertThat(FileValidator.safeDisplayName("a\"\r\nSet-Cookie: x.txt")).doesNotContain("\"", "\r", "\n", " ");
        assertThat(FileValidator.safeDisplayName("..")).isEqualTo("file");
    }
}
