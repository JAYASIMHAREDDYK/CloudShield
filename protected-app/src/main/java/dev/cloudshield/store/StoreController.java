package dev.cloudshield.store;

import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/app-api")
class StoreController {
    record Credentials(@Email @NotBlank @Size(max = 254) String email,
                       @NotBlank @Size(min = 12, max = 72) String password) {}
    record Registration(@Valid @jakarta.validation.constraints.NotNull Credentials credentials,
                        @NotBlank @Size(max = 80) String displayName) {}
    record Profile(String email, String displayName) {}
    record Listing(long id, String name, String description, BigDecimal price) {}

    private final Customers customers;
    private final Products products;
    private final BCryptPasswordEncoder passwords;
    private final JwtEncoder encoder;
    private final EntityManager entityManager;
    private final String dummyHash;

    StoreController(Customers customers, Products products, BCryptPasswordEncoder passwords,
                    JwtEncoder encoder, EntityManager entityManager) {
        this.customers = customers;
        this.products = products;
        this.passwords = passwords;
        this.encoder = encoder;
        this.entityManager = entityManager;
        this.dummyHash = passwords.encode(java.util.UUID.randomUUID().toString());
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    Profile register(@Valid @RequestBody Registration registration) {
        Credentials credentials = registration.credentials();
        verifyLength(credentials.password());
        Customer account = new Customer(credentials.email().toLowerCase(Locale.ROOT),
            registration.displayName(), passwords.encode(credentials.password()));
        try {
            entityManager.persist(account);
            entityManager.flush();
        } catch (jakarta.persistence.PersistenceException | DataIntegrityViolationException conflict) {
            if (conflict instanceof org.hibernate.exception.ConstraintViolationException
                || conflict.getCause() instanceof org.hibernate.exception.ConstraintViolationException
                || conflict instanceof DataIntegrityViolationException) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Account already exists");
            }
            throw conflict;
        }
        return new Profile(account.email, account.displayName);
    }

    @PostMapping("/login")
    Map<String, Object> login(@Valid @RequestBody Credentials credentials) {
        verifyLength(credentials.password());
        Customer account = customers.findById(credentials.email().toLowerCase(Locale.ROOT)).orElse(null);
        boolean verified = passwords.matches(credentials.password(), account == null ? dummyHash : account.passwordHash);
        if (!verified || account == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        return Map.of("token", StoreSecurity.issue(encoder, account.email), "expiresIn", 1800);
    }

    @GetMapping("/profile")
    Profile profile(@AuthenticationPrincipal Jwt jwt) {
        return customers.findById(jwt.getSubject()).map(account -> new Profile(account.email, account.displayName))
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }

    @GetMapping("/products")
    List<Listing> products(@RequestParam(defaultValue = "") @Size(max = 100) String search) {
        return products.findTop50ByNameContainingIgnoreCaseOrderById(search).stream()
            .map(product -> new Listing(product.id, product.name, product.description, product.price)).toList();
    }

    private void verifyLength(String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password exceeds 72 UTF-8 bytes");
        }
    }
}
