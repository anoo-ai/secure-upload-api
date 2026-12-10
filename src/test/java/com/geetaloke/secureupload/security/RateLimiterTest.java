package com.geetaloke.secureupload.security;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

/** Threat model D2: one client flooding uploads. */
class RateLimiterTest {

    @Test
    void allowsTheLimitThenBlocksUntilTheNextMinute() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T10:00:05Z"));
        RateLimiter limiter = new RateLimiter(2, clock);

        assertThat(limiter.tryAcquire("alice")).isTrue();
        assertThat(limiter.tryAcquire("alice")).isTrue();
        assertThat(limiter.tryAcquire("alice")).isFalse();
        assertThat(limiter.tryAcquire("bob")).as("other clients are not affected").isTrue();

        clock.now = Instant.parse("2026-01-01T10:01:00Z");
        assertThat(limiter.tryAcquire("alice")).isTrue();
    }

    static class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
