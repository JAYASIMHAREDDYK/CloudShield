package dev.cloudshield.gateway;

import java.util.Map;
import java.util.Set;

final class Endpoints {
    record Endpoint(String path, String method, String access) {}

    static final Map<String, Endpoint> STORE = Map.of(
        "/app-api/products", new Endpoint("/app-api/products", "GET", "PUBLIC_OR_API_KEY"),
        "/app-api/register", new Endpoint("/app-api/register", "POST", "PUBLIC"),
        "/app-api/login", new Endpoint("/app-api/login", "POST", "PUBLIC"),
        "/app-api/profile", new Endpoint("/app-api/profile", "GET", "CUSTOMER_JWT")
    );
    static final String SOC_LOGIN = "/api/auth/login";
    static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS");

    private Endpoints() {}

    static String label(String path) {
        if (STORE.containsKey(path) || path.equals(SOC_LOGIN)) return path;
        return path.startsWith("/app-api/") ? "/app-api/{unknown}" : "/api/{admin}";
    }

    static boolean login(String path) {
        return path.equals(SOC_LOGIN) || path.equals("/app-api/login");
    }
}
