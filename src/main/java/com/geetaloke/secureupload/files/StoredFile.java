package com.geetaloke.secureupload.files;

import java.time.Instant;

/** What we keep about an upload. The owner is the client whose API key uploaded it. */
public record StoredFile(String id, String owner, String name, FileType type, long size, String sha256,
                         Instant uploadedAt) {
}
