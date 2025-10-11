package dev.cloudshield.gateway;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class GatewayRoutes {
    @Bean
    RouteLocator protectedStore(RouteLocatorBuilder builder, @Value("${shield.store-url}") String storeUrl) {
        return builder.routes().route("protected-store", route -> route.path(Endpoints.STORE.keySet().toArray(String[]::new))
            .filters(filters -> filters.removeRequestHeader("X-API-Key")
                .removeRequestHeader("Forwarded").removeRequestHeader("X-Forwarded-For")
                .removeRequestHeader("X-Forwarded-Host").removeRequestHeader("X-Forwarded-Proto"))
            .uri(storeUrl)).build();
    }
}
