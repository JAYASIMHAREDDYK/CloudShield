package dev.cloudshield.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public final class Waf {
    public enum Severity {
        LOW(15), MEDIUM(30), HIGH(55), CRITICAL(80);
        private final int weight;
        Severity(int weight) { this.weight = weight; }
        public int weight() { return weight; }
    }

    public record Rule(String id, String category, Severity severity, boolean enabled, String literal) {}
    public record Finding(String rule, String category, Severity severity) {}

    private record Signature(String id, Pattern pattern) {
        Signature(String id, String pattern) { this(id, Pattern.compile(pattern)); }
    }

    // Fixed expressions have no unbounded nested repetitions or backreferences.
    private static final List<Signature> SIGNATURES = List.of(
        new Signature("sql", "\\bunion\\s{1,16}select\\b|\\bor\\s{1,8}['\"]?1['\"]?\\s{0,8}=\\s{0,8}['\"]?1\\b|\\bdrop\\s{1,16}table\\b"),
        new Signature("xss", "<\\s{0,8}script\\b|javascript\\s{0,8}:|\\bon(?:error|load)\\s{0,8}="),
        new Signature("traversal", "(?:^|[/\\\\])\\.\\.(?:[/\\\\]|$)"),
        new Signature("command", "[;&|]\\s{0,8}(?:sh|bash|cmd(?:\\.exe)?|powershell|whoami)\\b|\\$\\(")
    );
    private static final Set<String> INSPECTED_HEADERS = Set.of("user-agent", "referer", "content-type");
    public static final int MAX_TEXT = 32768;

    public static List<Rule> defaults() {
        return List.of(
            new Rule("sql", "SQL injection", Severity.HIGH, true, null),
            new Rule("xss", "Cross-site scripting", Severity.HIGH, true, null),
            new Rule("traversal", "Path traversal", Severity.HIGH, true, null),
            new Rule("command", "Command injection", Severity.CRITICAL, true, null),
            new Rule("headers", "Suspicious headers", Severity.HIGH, true, null),
            new Rule("malformed", "Malformed request", Severity.HIGH, true, null),
            new Rule("method", "Unexpected method", Severity.MEDIUM, true, null),
            new Rule("size", "Oversized request", Severity.HIGH, true, null)
        );
    }

    public List<Finding> inspect(List<Rule> rules, String path, String query, String body,
                                 Map<String, List<String>> headers) {
        List<String> values = new ArrayList<>();
        values.add(normalize(path));
        // Split query fields before decoding so parameter boundaries remain visible.
        if (query != null) {
            for (String field : bounded(query).split("&", -1)) {
                int separator = field.indexOf('=');
                values.add(normalize(field.substring(separator + 1).replace("+", " ")));
            }
        }
        values.add(bounded(body).toLowerCase(Locale.ROOT));
        INSPECTED_HEADERS.forEach(name -> headers.getOrDefault(name, List.of()).stream()
            .limit(4).map(Waf::normalize).forEach(values::add));
        List<Finding> findings = new ArrayList<>();
        for (Rule rule : rules) {
            if (rule.enabled() && matches(rule, values, headers)) {
                findings.add(new Finding(rule.id(), rule.category(), rule.severity()));
            }
        }
        return List.copyOf(findings);
    }

    private boolean matches(Rule rule, List<String> values, Map<String, List<String>> headers) {
        if (rule.literal() != null) {
            String literal = rule.literal().toLowerCase(Locale.ROOT);
            return values.stream().anyMatch(value -> value.contains(literal));
        }
        if (rule.id().equals("headers")) {
            return headers.containsKey("content-length") && headers.containsKey("transfer-encoding")
                || headers.getOrDefault("host", List.of()).size() > 1;
        }
        if (rule.id().equals("malformed")) {
            return values.stream().anyMatch(value -> value.indexOf(0) >= 0 || value.indexOf('\r') >= 0);
        }
        return SIGNATURES.stream().filter(signature -> signature.id().equals(rule.id()))
            .anyMatch(signature -> values.stream().anyMatch(value -> signature.pattern().matcher(value).find()));
    }

    public static String normalize(String value) {
        String normalized = bounded(value);
        for (int pass = 0; pass < 2 && normalized.indexOf('%') >= 0; pass++) {
            try {
                String decoded = URLDecoder.decode(normalized.replace("+", "%2B"), StandardCharsets.UTF_8);
                if (decoded.equals(normalized)) break;
                normalized = decoded;
            } catch (IllegalArgumentException invalidEscape) {
                break;
            }
        }
        return normalized.toLowerCase(Locale.ROOT);
    }

    private static String bounded(String value) {
        return value == null ? "" : value.substring(0, Math.min(value.length(), MAX_TEXT));
    }
}
