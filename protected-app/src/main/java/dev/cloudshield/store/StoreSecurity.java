package dev.cloudshield.store;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
class StoreSecurity {
    private static final String ISSUER = "cloudshield-store";

    @Bean
    BCryptPasswordEncoder passwords() { return new BCryptPasswordEncoder(12); }

    @Bean
    NimbusJwtEncoder storeEncoder(@Value("${shield.store-secret}") String secret) {
        return NimbusJwtEncoder.withSecretKey(key(secret)).algorithm(MacAlgorithm.HS256).build();
    }

    @Bean
    JwtDecoder storeDecoder(@Value("${shield.store-secret}") String secret) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(key(secret)).macAlgorithm(MacAlgorithm.HS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));
        return decoder;
    }

    private SecretKeySpec key(String secret) {
        if (secret.length() < 32) throw new IllegalArgumentException("Store signing key must have at least 32 characters");
        return new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    static String issue(JwtEncoder encoder, String email) {
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder().issuer(ISSUER).subject(email)
            .issuedAt(now).expiresAt(now.plusSeconds(1800)).audience(List.of("store")).build();
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
            .getTokenValue();
    }

    @Bean
    SecurityFilterChain firewall(HttpSecurity http) throws Exception {
        var resolver = new DefaultBearerTokenResolver();
        // The public product catalogue can also be called with a gateway API key.
        return http.csrf(csrf -> csrf.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth.requestMatchers("/actuator/health").permitAll()
                .requestMatchers(HttpMethod.GET, "/app-api/products").permitAll()
                .requestMatchers(HttpMethod.POST, "/app-api/register", "/app-api/login").permitAll()
                .requestMatchers(HttpMethod.GET, "/app-api/profile").authenticated()
                .anyRequest().denyAll())
            .oauth2ResourceServer(oauth -> oauth.bearerTokenResolver(resolver).jwt(jwt -> {})).build();
    }
}
