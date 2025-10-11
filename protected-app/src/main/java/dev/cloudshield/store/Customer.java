package dev.cloudshield.store;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.springframework.data.jpa.repository.JpaRepository;

@Entity
@Table(name = "customers")
class Customer {
    @Id
    String email;
    String displayName;
    String passwordHash;

    protected Customer() {}

    Customer(String email, String displayName, String passwordHash) {
        this.email = email;
        this.displayName = displayName;
        this.passwordHash = passwordHash;
    }
}

interface Customers extends JpaRepository<Customer, String> {}
