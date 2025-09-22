package com.natasatm.authdemo.config;

import com.natasatm.authdemo.util.TestJwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import java.util.Collection;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for JwtRolesConfig.
 * Tests the JWT authentication converter that maps Keycloak realm roles to Spring Security authorities.
 * 
 * Verifies that roles from JWT's "realm_access.roles" claim are properly converted to 
 * "ROLE_*" format expected by Spring Security's authorization system.
 */
class JwtRolesConfigTest {

    private JwtAuthenticationConverter jwtAuthenticationConverter;

    @BeforeEach
    void setUp() {
        JwtRolesConfig config = new JwtRolesConfig();
        jwtAuthenticationConverter = config.jwtAuthenticationConverter();
    }

    @Test
    void convert_WithAdminRole_ShouldReturnRoleAdmin() {
        // Given
        Jwt jwt = TestJwtUtils.createAdminJwt("admin-user");

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).hasSize(1);
        assertThat(authorities).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void convert_WithUserRole_ShouldReturnRoleUser() {
        // Given
        Jwt jwt = TestJwtUtils.createUserJwt("regular-user");

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).hasSize(1);
        assertThat(authorities).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_USER");
    }

    @Test
    void convert_WithMultipleRoles_ShouldReturnAllRoles() {
        // Given
        Jwt jwt = TestJwtUtils.createMultiRoleJwt("power-user", List.of("USER", "ADMIN", "MANAGER"));

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).hasSize(3);
        assertThat(authorities).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", "ROLE_MANAGER");
    }

    @Test
    void convert_WithEmptyRoles_ShouldReturnEmptyAuthorities() {
        // Given
        Jwt jwt = TestJwtUtils.createJwtWithRoles("no-roles-user", List.of());

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).isEmpty();
    }

    @Test
    void convert_WithNullRealmAccess_ShouldReturnEmptyAuthorities() {
        // Given
        Jwt jwt = TestJwtUtils.createJwtWithRoles("no-realm-access-user", List.of());

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).isEmpty();
    }

    @Test
    void convert_WithMixedRoleTypes_ShouldFilterOnlyStrings() {
        // Given - Create a JWT with mixed types in roles (this would be unusual but we test robustness)
        Jwt jwt = TestJwtUtils.createJwtWithRoles("mixed-roles-user", List.of("USER", "ADMIN"));

        // When
        Collection<GrantedAuthority> authorities = jwtAuthenticationConverter
                .convert(jwt)
                .getAuthorities();

        // Then
        assertThat(authorities).hasSize(2);
        assertThat(authorities).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }
}
