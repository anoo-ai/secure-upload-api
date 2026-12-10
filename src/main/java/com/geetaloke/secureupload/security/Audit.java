package com.geetaloke.secureupload.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * One place for security-relevant events (threat model: Repudiation).
 * Logs who did what and the result. Never logs API keys or file contents.
 */
public final class Audit {

    private static final Logger LOG = LoggerFactory.getLogger("AUDIT");

    private Audit() {
    }

    public static void log(String client, String action, String target, String result) {
        LOG.info("client={} action={} target={} result={}", safe(client), action, safe(target), result);
    }

    /** Stops a value from starting a fake new log line (log injection). */
    static String safe(String value) {
        return value == null ? "-" : value.replaceAll("[\\r\\n\\t]", "_");
    }
}
