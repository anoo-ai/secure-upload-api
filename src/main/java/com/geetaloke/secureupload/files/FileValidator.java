package com.geetaloke.secureupload.files;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Decides whether an upload is accepted (threat model: Tampering, Elevation of privilege).
 *
 * Checks, in order:
 *   1. not empty, not over the size limit
 *   2. extension is on the allowlist (the last extension, so "invoice.pdf.exe" is an .exe)
 *   3. the bytes really are that type (magic bytes), so "malware.exe" renamed to "report.pdf" is refused
 *   4. text files are valid UTF-8 with no NUL bytes
 */
@Component
public class FileValidator {

    private final long maxBytes;

    public FileValidator(@Value("${secureupload.max-file-bytes:5242880}") long maxBytes) {
        this.maxBytes = maxBytes;
    }

    public FileType validate(String originalName, byte[] content) {
        if (content.length == 0) {
            throw new RejectedFileException("file is empty");
        }
        if (content.length > maxBytes) {
            throw new RejectedFileException("file is larger than " + maxBytes + " bytes");
        }
        String extension = extensionOf(originalName);
        FileType type = FileType.forExtension(extension)
                .orElseThrow(() -> new RejectedFileException("file type not allowed; use pdf, png, jpg or txt"));
        if (!type.startsWithMagic(content)) {
            throw new RejectedFileException("file content does not match its ." + extension + " extension");
        }
        if (type == FileType.TEXT && !isCleanUtf8(content)) {
            throw new RejectedFileException("text file must be UTF-8 without binary content");
        }
        return type;
    }

    static String extensionOf(String name) {
        if (name == null) {
            return "";
        }
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static boolean isCleanUtf8(byte[] content) {
        for (byte b : content) {
            if (b == 0) {
                return false;
            }
        }
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(content));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    /**
     * Makes a display name safe to echo back in a download header: drops any folder path and keeps
     * only letters, digits, dot, dash and underscore. It is never used as a path on disk.
     */
    public static String safeDisplayName(String originalName) {
        String name = originalName == null ? "file" : originalName;
        name = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
        name = name.replaceAll("[^A-Za-z0-9._-]", "_");
        if (name.isBlank() || name.chars().allMatch(c -> c == '.')) {
            name = "file";
        }
        return name.length() > 100 ? name.substring(name.length() - 100) : name;
    }
}
