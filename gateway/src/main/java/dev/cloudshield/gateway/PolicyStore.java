package dev.cloudshield.gateway;

import jakarta.persistence.*;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

@Entity
@Table(name = "security_policy")
class PolicyRow {
    @Id int id = 1;
    @Version long revision;
    String document;
}

interface Policies extends JpaRepository<PolicyRow, Integer> {}

@Service
class PolicyStore {
    record Snapshot(long revision, Policy policy) {}

    private final Policies policies;
    private final ObjectMapper json;
    private volatile Snapshot cached = new Snapshot(-1, Policy.defaults());

    PolicyStore(Policies policies, ObjectMapper json) {
        this.policies = policies;
        this.json = json;
        refresh();
    }

    Snapshot current() { return cached; }

    @Scheduled(fixedDelay = 2000)
    void refresh() {
        policies.findById(1).filter(row -> row.revision > cached.revision()).ifPresent(this::cache);
    }

    @Transactional
    Snapshot replace(long revision, Policy policy) {
        policy.validateRelationships();
        PolicyRow row = policies.findById(1).orElseGet(PolicyRow::new);
        long actual = row.document == null ? -1 : row.revision;
        if (actual != revision) throw new OptimisticLockingFailureException("Policy changed. Reload and retry.");
        row.document = json.writeValueAsString(policy);
        // Publish the cache only after the service transaction commits, via the next read or refresh.
        PolicyRow saved = policies.saveAndFlush(row);
        return new Snapshot(saved.revision, policy);
    }

    private synchronized void cache(PolicyRow row) {
        if (row.revision > cached.revision()) cached = new Snapshot(row.revision, json.readValue(row.document, Policy.class));
    }
}
