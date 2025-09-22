package com.natasatm.authdemo.api;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;


/**
 * Unit tests for AdminController.
 * Tests role-based access control using @PreAuthorize("hasRole('ADMIN')").
 * Verifies that only users with ADMIN role can access the protected endpoint.
 * 
 * Uses both @WithMockUser and JWT token approaches to test different authentication scenarios.
 */
@WebMvcTest(AdminController.class)
@ActiveProfiles("test")
@Import(AdminControllerTest.TestSecurityConfig.class)
class AdminControllerTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    JwtDecoder jwtDecoder;

    // ---------- MockUser variants (cleaner to use roles instead of authorities) ----------
    @Test
    @org.springframework.security.test.context.support.WithMockUser(roles = "ADMIN")
    void adminOnly_WithAdminRole_ShouldReturnOk() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    @org.springframework.security.test.context.support.WithMockUser(roles = "USER")
    void adminOnly_WithUserRole_ShouldReturnForbidden() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isForbidden());
    }

    @Test
    @org.springframework.security.test.context.support.WithMockUser
    void adminOnly_WithNoRoles_ShouldReturnForbidden() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isForbidden());
    }

    // ---------- JWT variants ----------
    @Test
    void adminOnly_WithJwtToken_AdminRole_ShouldReturnOk() throws Exception {
        Jwt adminJwt = Jwt.withTokenValue("token-admin")
                .header("alg", "none")
                .claim("realm_access", Map.of("roles", List.of("ADMIN")))
                .subject("admin-user")
                .build();

        // Mock the decoder to return our JWT when this token is received
        when(jwtDecoder.decode("token-admin")).thenReturn(adminJwt);

        mockMvc.perform(get("/api/admin/only")
                        .header("Authorization", "Bearer token-admin"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    void adminOnly_WithJwtToken_UserRole_ShouldReturnForbidden() throws Exception {
        Jwt userJwt = Jwt.withTokenValue("token-user")
                .header("alg", "none")
                .claim("realm_access", Map.of("roles", List.of("USER")))
                .subject("regular-user")
                .build();

        when(jwtDecoder.decode("token-user")).thenReturn(userJwt);

        mockMvc.perform(get("/api/admin/only")
                        .header("Authorization", "Bearer token-user"))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminOnly_WithJwtToken_MultipleRoles_ShouldReturnOk() throws Exception {
        Jwt multiRoleJwt = Jwt.withTokenValue("token-multi")
                .header("alg", "none")
                .claim("realm_access", Map.of("roles", List.of("USER", "ADMIN")))
                .subject("power-user")
                .build();

        when(jwtDecoder.decode("token-multi")).thenReturn(multiRoleJwt);

        mockMvc.perform(get("/api/admin/only")
                        .header("Authorization", "Bearer token-multi"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    void adminOnly_WithoutAuthentication_ShouldReturnUnauthorized() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isUnauthorized());
    }

    // ---------- Test Security layer for this slice ----------
    @TestConfiguration
    @EnableMethodSecurity // Required for @PreAuthorize to work in @WebMvcTest
    static class TestSecurityConfig {

        @Bean
        SecurityFilterChain testChain(HttpSecurity http, JwtAuthenticationConverter jwtAuthConverter) throws Exception {
            return http
                    .csrf(csrf -> csrf.disable())
                    .exceptionHandling(e -> e
                            .authenticationEntryPoint(new org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint())
                            .accessDeniedHandler(new org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler())
                    )
                    .authorizeHttpRequests(a -> a
                            .anyRequest().authenticated())
                    .oauth2ResourceServer(o -> o.jwt(j -> j.jwtAuthenticationConverter(jwtAuthConverter)))
                    .build();
        }

        // Converter that maps Keycloak's realm_access.roles -> ROLE_*
        @Bean
        JwtAuthenticationConverter jwtAuthConverter() {
            var c = new JwtAuthenticationConverter();
            c.setJwtGrantedAuthoritiesConverter(jwt -> {
                var roles = ((Map<String, Object>) jwt.getClaims()
                        .getOrDefault("realm_access", Map.of()))
                        .getOrDefault("roles", List.of());
                var list = new java.util.ArrayList<org.springframework.security.core.GrantedAuthority>();
                if (roles instanceof Iterable<?> it) {
                    for (Object r : it) {
                        if (r instanceof String s) list.add(new SimpleGrantedAuthority("ROLE_" + s));
                    }
                }
                return list;
            });
            return c;
        }

        // Mock decoder - not used in this slice since we use .with(jwt()), but doesn't hurt
        @Bean @Primary
        JwtDecoder jwtDecoder() { return Mockito.mock(JwtDecoder.class); }
    }
}