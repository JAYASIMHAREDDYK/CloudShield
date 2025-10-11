package dev.cloudshield.security;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Risk {
    public enum Bot { NORMAL, AUTOMATED, SUSPICIOUS, HIGH_RISK }
    public enum Level { LOW, MEDIUM, HIGH, CRITICAL }
    public enum Action { ALLOW, ALERT, RATE_LIMIT, BLOCK }
    public record BotResult(int score, Bot classification, Map<String, Integer> reasons) {}
    public record Assessment(int score, Level level, Action action, Map<String, Integer> reasons) {}

    private Risk() {}

    public static BotResult bot(int frequency, int repetitions, String userAgent, boolean accepts,
                                boolean allowlisted, int automated, int suspicious, int high) {
        Map<String, Integer> reasons = new LinkedHashMap<>();
        if (!allowlisted) {
            if (frequency >= 20) reasons.put("High request frequency", 25);
            if (repetitions >= 12) reasons.put("Repeated endpoint and request shape", 25);
            if (userAgent == null || userAgent.isBlank()) reasons.put("Missing user agent", 15);
            else if (userAgent.toLowerCase(java.util.Locale.ROOT).matches("^(curl|wget|python-requests|headless).*")) {
                reasons.put("Automation user agent", 15);
            }
            if (!accepts) reasons.put("Missing accept header", 10);
        }
        int score = reasons.values().stream().mapToInt(Integer::intValue).sum();
        Bot classification = score >= high ? Bot.HIGH_RISK : score >= suspicious ? Bot.SUSPICIOUS
            : score >= automated ? Bot.AUTOMATED : Bot.NORMAL;
        return new BotResult(score, classification, Map.copyOf(reasons));
    }

    public static Assessment assess(List<Waf.Finding> findings, BotResult bot, int frequency, int failures,
                                    boolean blocked, boolean limited, boolean monitor, int alertAt, int blockAt) {
        Map<String, Integer> reasons = new LinkedHashMap<>();
        findings.forEach(finding -> reasons.put("WAF " + finding.rule(), finding.severity().weight()));
        bot.reasons().forEach((reason, weight) -> reasons.put(reason, weight / 2));
        if (frequency >= 20) reasons.put("Traffic burst", 10);
        if (failures > 0) reasons.put("Recent authentication failures", Math.min(failures, 5) * 6);
        if (limited) reasons.put("Rate threshold exceeded", 35);
        if (blocked) reasons.put("IP block active", 80);
        int score = Math.min(100, reasons.values().stream().mapToInt(Integer::intValue).sum());
        Level level = score <= 25 ? Level.LOW : score <= 50 ? Level.MEDIUM
            : score <= 75 ? Level.HIGH : Level.CRITICAL;
        Action action = blocked ? Action.BLOCK : limited ? Action.RATE_LIMIT
            : !monitor && !findings.isEmpty() && score >= blockAt ? Action.BLOCK
            : !findings.isEmpty() || score >= alertAt ? Action.ALERT : Action.ALLOW;
        return new Assessment(score, level, action, Map.copyOf(reasons));
    }
}
