package dev.cloudshield.gateway;

import java.time.Duration;
import java.util.List;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

@Component
class TrafficGuard {
    record Decision(int code, long waitMillis, int frequency, int repeats, int failures) {
        boolean limited() { return code == 1 || code == 2; }
        boolean activatedBlock() { return code == 2; }
        boolean blocked() { return code == 3; }
        long retrySeconds() { return Math.max(1, (waitMillis + 999) / 1000); }
    }

    static final Decision EXEMPT = new Decision(0, 0, 0, 0, 0);
    private static final RedisScript<List> TRAFFIC = RedisScript.of(new ClassPathResource("redis/traffic.lua"), List.class);
    private static final RedisScript<Long> FAILURE = RedisScript.of(new ClassPathResource("redis/failure.lua"), Long.class);
    private static final String PREFIX = "cloudshield:{traffic}:";

    private final ReactiveStringRedisTemplate redis;

    TrafficGuard(ReactiveStringRedisTemplate redis) { this.redis = redis; }

    Mono<Decision> inspect(String ip, String endpoint, String shape, boolean login, Policy policy) {
        String client = PREFIX + ip + ":";
        List<String> keys = List.of(blockKey(ip), client + "bucket", client + "endpoint:" + endpoint,
            PREFIX + "global:" + endpoint, client + "frequency", client + "shape:" + endpoint + ":" + shape,
            client + "violations", failureKey(ip));
        return redis.execute(TRAFFIC, keys, List.of(
            Integer.toString(policy.ipRate()), Integer.toString(policy.ipBurst()), Integer.toString(policy.endpointRate()),
            Integer.toString(policy.endpointBurst()), Integer.toString(policy.burstViolations()),
            Integer.toString(policy.blockSeconds()), login ? "1" : "0", Integer.toString(policy.loginFailures()),
            Integer.toString(policy.globalEndpointRate())))
            .single().map(row -> new Decision(number(row, 0).intValue(), number(row, 1).longValue(),
                number(row, 2).intValue(), number(row, 3).intValue(), number(row, 4).intValue()));
    }

    Mono<Long> authFailure(String ip) { return redis.execute(FAILURE, List.of(failureKey(ip)), List.of()).single(); }

    Mono<Boolean> block(String ip, Duration duration) { return redis.opsForValue().set(blockKey(ip), "MANUAL", duration); }

    Mono<Long> unblock(String ip) { return redis.delete(blockKey(ip)); }

    Mono<Duration> blockTtl(String ip) { return redis.getExpire(blockKey(ip)); }

    private static Number number(List<?> row, int index) { return (Number) row.get(index); }
    private static String blockKey(String ip) { return PREFIX + ip + ":block"; }
    private static String failureKey(String ip) { return PREFIX + ip + ":failures"; }
}
