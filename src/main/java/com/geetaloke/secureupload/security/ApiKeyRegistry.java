package com.geetaloke.secureupload.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Knows which API keys are valid and which client each belongs to.
 *
 * Keys are configured as SHA-256 hashes ("client:hash,client:hash"), so the config file and
 * environment never hold a usable key. Comparison uses MessageDigest.isEqual, which takes the
 * same time whether the first or last byte differs (no timing leak).
 * With no keys configured, nobody gets in: the service fails closed.
 */
@Component
public class ApiKeyRegistry {

    private final Map<String, byte[]> hashesByClient = new LinkedHashMap<>();

    public ApiKeyRegistry(@Value("${secureupload.api-keys:}") String config) {
        for (String entry : config.split(",")) {
            if (entry.isBlank()) {
                continue;
            }
            String[] parts = entry.trim().split(":");
            if (parts.length != 2 || parts[1].length() != 64) {
                throw new IllegalArgumentException("api-keys entries must look like client:<64 hex chars of sha256>");
            }
            hashesByClient.put(parts[0], HexFormat.of().parseHex(parts[1]));
        }
    }

    public Optional<String> clientFor(String presentedKey) {
        if (presentedKey == null || presentedKey.isBlank()) {
            return Optional.empty();
        }
        byte[] presented = sha256(presentedKey);
        String match = null;
        for (Map.Entry<String, byte[]> e : hashesByClient.entrySet()) {
            // check every entry, so timing doesn't reveal which position matched
            if (MessageDigest.isEqual(presented, e.getValue())) {
                match = e.getKey();
            }
        }
        return Optional.ofNullable(match);
    }

    public static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
