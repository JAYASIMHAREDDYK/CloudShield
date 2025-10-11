package dev.cloudshield.gateway;

import dev.cloudshield.security.Waf;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

record Policy(
    boolean monitorOnly, boolean requireProductKey,
    @Min(1) @Max(10000) int ipRate, @Min(1) @Max(10000) int ipBurst,
    @Min(1) @Max(10000) int endpointRate, @Min(1) @Max(10000) int endpointBurst,
    @Min(1) @Max(30000) int globalEndpointRate,
    @Min(2) @Max(1000) int burstViolations, @Min(5) @Max(86400) int blockSeconds,
    @Min(2) @Max(30) int loginFailures,
    @Min(1) @Max(100) int alertScore, @Min(1) @Max(100) int blockScore,
    @Min(1) @Max(75) int automatedBot, @Min(1) @Max(75) int suspiciousBot, @Min(1) @Max(75) int highBot,
    @Min(1024) @Max(32768) int maxBodyBytes,
    @Min(1) @Max(365) int retentionDays,
    @Min(1) @Max(100) int notificationScore, @Min(2) @Max(100) int repeatedAlerts,
    @NotNull @Size(max = 254) String emailRecipient,
    @NotNull @Size(max = 100) Set<@NotBlank String> ipAllowlist,
    @NotNull @Size(max = 100) Set<@NotBlank String> botAllowlist,
    @NotNull @Size(max = 4) Set<@NotBlank String> wafAllowlist,
    @NotNull @Size(max = 32) List<@NotNull @Valid RuleSpec> rules
) {
    record RuleSpec(@NotBlank @Pattern(regexp = "[a-z][a-z0-9_-]{0,39}") String id,
                    @NotBlank @Size(max = 70) String category, @NotNull Waf.Severity severity,
                    boolean enabled, @Size(min = 3, max = 100) String literal) {
        Waf.Rule toRule() { return new Waf.Rule(id, category, severity, enabled, literal); }
    }

    static final Set<String> BUILT_IN = Waf.defaults().stream().map(Waf.Rule::id)
        .collect(java.util.stream.Collectors.toUnmodifiableSet());

    static Policy defaults() {
        return new Policy(false, false, 30, 60, 15, 30, 240, 18, 45, 5, 26, 51, 20, 40, 60,
            16384, 14, 76, 4, "", Set.of(), Set.of(), Set.of(), Waf.defaults().stream()
                .map(rule -> new RuleSpec(rule.id(), rule.category(), rule.severity(), rule.enabled(), rule.literal()))
                .toList());
    }

    void validateRelationships() {
        if (!(automatedBot < suspiciousBot && suspiciousBot < highBot) || alertScore > blockScore) {
            throw new IllegalArgumentException("Thresholds must be in ascending order");
        }
        if (!emailRecipient.isBlank() && !emailRecipient.matches("[^\\s@,<>]+@[^\\s@,<>]+\\.[^\\s@,<>]+")) {
            throw new IllegalArgumentException("Enter one valid notification email address");
        }
        checkIps(ipAllowlist);
        checkIps(botAllowlist);
        if (!Endpoints.STORE.keySet().containsAll(wafAllowlist)) {
            throw new IllegalArgumentException("WAF allowlist accepts exact protected endpoint paths");
        }
        Set<String> ids = new HashSet<>();
        for (RuleSpec rule : rules) {
            if (!ids.add(rule.id()) || BUILT_IN.contains(rule.id()) != (rule.literal() == null)
                || (rule.literal() != null && rule.literal().isBlank())) {
                throw new IllegalArgumentException("Rules require unique IDs and custom rules require a literal");
            }
        }
        if (!ids.containsAll(BUILT_IN)) throw new IllegalArgumentException("Disable built-in rules to turn them off");
    }

    private static void checkIps(Set<String> ips) {
        for (String ip : ips) {
            if (!ClientIp.normalize(ip).equals(ip)) {
                throw new IllegalArgumentException("Use canonical address " + ClientIp.normalize(ip));
            }
        }
    }

    List<Waf.Rule> wafRules() { return rules.stream().map(RuleSpec::toRule).toList(); }
}
