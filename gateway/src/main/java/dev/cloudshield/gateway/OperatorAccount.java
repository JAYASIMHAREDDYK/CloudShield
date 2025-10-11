package dev.cloudshield.gateway;

import jakarta.persistence.*;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

@Entity
@Table(name = "operator_account")
class OperatorAccount {
    enum Role { ADMIN, ANALYST, VIEWER }

    @Id
    String email;
    String passwordHash;
    @Enumerated(EnumType.STRING)
    Role role;
    boolean enabled;

    protected OperatorAccount() {}

    OperatorAccount(String email, String passwordHash, Role role) {
        this.email = email;
        this.passwordHash = passwordHash;
        this.role = role;
        this.enabled = true;
    }
}

interface Operators extends JpaRepository<OperatorAccount, String> {
    List<OperatorAccount> findTop100ByOrderByEmail();
}
