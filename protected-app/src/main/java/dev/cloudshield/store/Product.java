package dev.cloudshield.store;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

@Entity
@Table(name = "products")
class Product {
    @Id
    Long id;
    String name;
    String description;
    BigDecimal price;
}

interface Products extends JpaRepository<Product, Long> {
    List<Product> findTop50ByNameContainingIgnoreCaseOrderById(String name);
}
