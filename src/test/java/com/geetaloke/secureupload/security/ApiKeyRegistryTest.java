package com.geetaloke.secureupload.security;

import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Threat model S1: who is calling. */
class ApiKeyRegistryTest {

    static String hash(String key) {
        return HexFormat.of().formatHex(ApiKeyRegistry.sha256(key));
    }

    private final ApiKeyRegistry registry =
            new ApiKeyRegistry("alice:" + hash("alice-key") + ",bob:" + hash("bob-key"));

    @Test
    void validKeyIdentifiesItsClient() {
        assertThat(registry.clientFor("alice-key")).contains("alice");
        assertThat(registry.clientFor("bob-key")).contains("bob");
    }

    @Test
    void wrongMissingOrHashedKeyIsRejected() {
        assertThat(registry.clientFor("alice-key ")).isEmpty();
        assertThat(registry.clientFor("")).isEmpty();
        assertThat(registry.clientFor(null)).isEmpty();
        // knowing the stored hash is not enough to log in
        assertThat(registry.clientFor(hash("alice-key"))).isEmpty();
    }

    @Test
    void noConfiguredKeysMeansNobodyGetsIn() {
        assertThat(new ApiKeyRegistry("").clientFor("anything")).isEmpty();
    }

    @Test
    void plaintextKeyInConfigIsRefusedAtStartup() {
        assertThatThrownBy(() -> new ApiKeyRegistry("alice:my-plain-key")).isInstanceOf(IllegalArgumentException.class);
    }
}
