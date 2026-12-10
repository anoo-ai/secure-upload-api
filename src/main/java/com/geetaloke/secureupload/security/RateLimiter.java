package com.geetaloke.secureupload.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Limits each client to N uploads per minute (threat model: Denial of service).
 * A simple fixed-window counter in memory. With several app instances you would move this
 * to Redis or the API gateway.
 */
@Component
public class RateLimiter {

    private record Window(long minute, int count) { }

    private final int limitPerMinute;
    private final Clock clock;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    @Autowired
    public RateLimiter(@Value("${secureupload.rate-limit-per-minute:20}") int limitPerMinute) {
        this(limitPerMinute, Clock.systemUTC());
    }

    RateLimiter(int limitPerMinute, Clock clock) {
        this.limitPerMinute = limitPerMinute;
        this.clock = clock;
    }

    public boolean tryAcquire(String client) {
        long minute = clock.millis() / 60_000;
        Window updated = windows.compute(client, (k, w) ->
                (w == null || w.minute() != minute) ? new Window(minute, 1) : new Window(minute, w.count() + 1));
        return updated.count() <= limitPerMinute;
    }
}
