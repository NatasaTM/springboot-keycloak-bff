package com.natasatm.authdemo.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * @author Natasa Todorov Markovic

 *  Maps Keycloak realm roles from the JWT into Spring Security authorities.

 *   Keycloak includes roles under the claim "realm_access.roles".
 *   Example:
 *     {
 *      "realm_access": {
 *          "roles": ["USER", "ADMIN"]
 *       }
 *     }
 *
 *   Spring expects authorities in the format "ROLE_USER", "ROLE_ADMIN".
 */
@Configuration
public class JwtRolesConfig {
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter conv = new JwtAuthenticationConverter();

        conv.setJwtGrantedAuthoritiesConverter(jwt -> {
            // Extract roles from claim "realm_access.roles"
            @SuppressWarnings("unchecked") // Safe: Keycloak always returns List<String> here
            List<String> roles = Optional.ofNullable(jwt.getClaimAsMap("realm_access"))
                    .map(m -> (List<String>) m.get("roles"))
                    .orElse(List.of());

            // Convert roles into Spring authorities (prefix "ROLE_")
            return roles.stream()
                    .map(r -> new SimpleGrantedAuthority("ROLE_" + r))
                    .map(GrantedAuthority.class::cast)
                    .toList();
        });

        return conv;
    }
}
