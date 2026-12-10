package com.geetaloke.secureupload.files;

/** Thrown when an upload fails validation. The message is safe to show to the client. */
public class RejectedFileException extends RuntimeException {
    public RejectedFileException(String reason) {
        super(reason);
    }
}
