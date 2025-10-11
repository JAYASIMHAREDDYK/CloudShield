package dev.cloudshield.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import reactor.core.publisher.Mono;

@Configuration
class ManagementSecurity {
    static final String ISSUER = "cloudshield-ops";
    static final long TOKEN_SECONDS = 1800;

    @Bean
    BCryptPasswordEncoder passwords() { return new BCryptPasswordEncoder(12); }

    @Bean
    JwtEncoder encoder(@Value("${shield.signing-secret}") String secret) {
        return NimbusJwtEncoder.withSecretKey(signingKey(secret)).algorithm(MacAlgorithm.HS256).build();
    }

    @Bean
    ReactiveJwtDecoder decoder(@Value("${shield.signing-secret}") String secret) {
        var decoder = NimbusReactiveJwtDecoder.withSecretKey(signingKey(secret)).macAlgorithm(MacAlgorithm.HS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(
            new JwtIssuerValidator(ISSUER), new JwtAudienceValidator("ops"), new JwtTimestampValidator(Duration.ZERO)));
        return decoder;
    }

    private SecretKeySpec signingKey(String secret) {
        if (secret.length() < 32) throw new IllegalArgumentException("Gateway signing key must have at least 32 characters");
        return new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    static String issue(JwtEncoder encoder, String subject) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer(ISSUER).subject(subject).audience(List.of("ops"))
            .issuedAt(now).expiresAt(now.plusSeconds(TOKEN_SECONDS)).build();
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
            .getTokenValue();
    }

    private Mono<AbstractAuthenticationToken> operator(Operators operators, Jwt jwt) {
        return Blocking.io(() -> operators.findById(jwt.getSubject()).filter(account -> account.enabled)
            .map(account -> (AbstractAuthenticationToken) new JwtAuthenticationToken(jwt,
                List.of(new SimpleGrantedAuthority("ROLE_" + account.role))))
            .orElseThrow(() -> new BadCredentialsException("Account disabled or missing")));
    }

    @Bean
    CorsConfigurationSource cors(@Value("${shield.cors-origins}") String origins) {
        CorsConfiguration policy = new CorsConfiguration();
        policy.setAllowedOrigins(Arrays.stream(origins.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList());
        policy.setAllowedMethods(List.of("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"));
        policy.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-API-Key"));
        policy.setExposedHeaders(List.of("X-Request-ID", "Retry-After", "Content-Disposition"));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", policy);
        return source;
    }

    @Bean
    @Order(0)
    SecurityWebFilterChain management(ServerHttpSecurity http, Operators operators, CorsConfigurationSource cors) {
        return common(http, cors)
            .securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
            .authorizeExchange(auth -> auth.pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                .pathMatchers(HttpMethod.POST, Endpoints.SOC_LOGIN).permitAll()
                .pathMatchers("/api/admin/**").hasRole("ADMIN")
                .pathMatchers(HttpMethod.GET, "/api/**").hasAnyRole("ADMIN", "ANALYST", "VIEWER")
                .pathMatchers("/api/security/**").hasAnyRole("ADMIN", "ANALYST")
                .anyExchange().denyAll())
            .oauth2ResourceServer(oauth -> oauth.jwt(jwt -> jwt.jwtAuthenticationConverter(token -> operator(operators, token))))
            .build();
    }

    @Bean
    @Order(1)
    SecurityWebFilterChain publicRoutes(ServerHttpSecurity http, CorsConfigurationSource cors) {
        return common(http, cors).authorizeExchange(auth -> auth
            .pathMatchers("/app-api/**", "/actuator/health", "/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html")
            .permitAll().anyExchange().denyAll()).build();
    }

    private ServerHttpSecurity common(ServerHttpSecurity http, CorsConfigurationSource cors) {
        return http.csrf(csrf -> csrf.disable()).cors(config -> config.configurationSource(cors))
            .requestCache(cache -> cache.disable())
            .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
            .headers(headers -> headers.contentSecurityPolicy(csp -> csp
                .policyDirectives("default-src 'none'; frame-ancestors 'none'")));
    }
}
