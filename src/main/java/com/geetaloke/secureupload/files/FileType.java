package com.geetaloke.secureupload.files;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * The only file types the API accepts. Each has its allowed extensions and the "magic bytes"
 * real files of that type start with. The content type we send back on download comes from
 * here, never from what the uploader claimed.
 */
public enum FileType {
    PDF("application/pdf", List.of("pdf"), new byte[]{'%', 'P', 'D', 'F', '-'}),
    PNG("image/png", List.of("png"), new byte[]{(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}),
    JPEG("image/jpeg", List.of("jpg", "jpeg"), new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF}),
    TEXT("text/plain; charset=utf-8", List.of("txt"), null); // text has no signature; checked separately

    private final String contentType;
    private final List<String> extensions;
    private final byte[] magic;

    FileType(String contentType, List<String> extensions, byte[] magic) {
        this.contentType = contentType;
        this.extensions = extensions;
        this.magic = magic;
    }

    public String contentType() {
        return contentType;
    }

    public static Optional<FileType> forExtension(String extension) {
        return Arrays.stream(values()).filter(t -> t.extensions.contains(extension)).findFirst();
    }

    boolean startsWithMagic(byte[] content) {
        if (magic == null) {
            return true;
        }
        if (content.length < magic.length) {
            return false;
        }
        return Arrays.equals(Arrays.copyOf(content, magic.length), magic);
    }
}
