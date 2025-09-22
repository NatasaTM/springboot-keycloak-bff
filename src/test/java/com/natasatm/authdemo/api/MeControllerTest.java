package com.natasatm.authdemo.api;

import com.natasatm.authdemo.config.JwtRolesConfig;
import com.natasatm.authdemo.util.TestJwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.security.config.Customizer;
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

import static org.hamcrest.Matchers.*;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;


/**
 * Unit tests for MeController.
 * Tests JWT token parsing and user information extraction.
 * Verifies both public and protected endpoints work correctly.
 * 
 * Tests various JWT scenarios including multi-role tokens, empty roles, and expired tokens.
 */
@WebMvcTest(MeController.class)
@ActiveProfiles("test")
@Import({MeControllerTest.TestSecurityConfig.class, JwtRolesConfig.class})
class MeControllerTest {

    @Autowired
    private MockMvc mockMvc;

    // We use the real JwtDecoder bean from TestSecurityConfig (mock), but we explicitly "catch" it here
    @Autowired
    private JwtDecoder jwtDecoder;

    // Helper: quickly add ROLE_* via spring-security-test jwt() post-processor
    private static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor withRole(String role) {
        return jwt().authorities(new SimpleGrantedAuthority("ROLE_" + role));
    }

    @BeforeEach
    void setupDecoder() {
        // By default: if test uses .with(jwt()) (i.e. bypasses decoder), this mock is not used.
        // But for expired token test we use Authorization header, so this mock will be called.
        Mockito.reset(jwtDecoder);
    }

    @Test
    void ping_PublicEndpoint_ShouldReturnOk() throws Exception {
        mockMvc.perform(get("/api/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void me_WithMultiRoleJwt_ShouldReturnAllRoles() throws Exception {
        Jwt multiRoleJwt = TestJwtUtils.createMultiRoleJwt("multi-user", List.of("USER", "ADMIN", "MANAGER"));

        mockMvc.perform(get("/api/me").with(jwt().jwt(multiRoleJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("multi-user"))
                .andExpect(jsonPath("$.roles", containsInAnyOrder("USER", "ADMIN", "MANAGER")));
    }

    @Test
    void me_WithJwtWithoutRoles_ShouldReturnEmptyRoles() throws Exception {
        // JWT that has no roles (e.g. realm_access.roles = [])
        Jwt noRolesJwt = TestJwtUtils.createJwtWithRoles("no-roles", List.of());

        mockMvc.perform(get("/api/me").with(jwt().jwt(noRolesJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("no-roles"))
                // We expect an EMPTY array instead of "no value"
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles", hasSize(0)));
    }

    @Test
    void me_WithExpiredJwt_ShouldReturnUnauthorized() throws Exception {
        // We don't use .with(jwt()), but send Bearer and let filters call the decoder
        // Set up mock decoder to throw exception for "expired" token
        when(jwtDecoder.decode("expired")).thenThrow(
                new org.springframework.security.oauth2.jwt.JwtValidationException(
                        "expired token",
                        java.util.List.of(new org.springframework.security.oauth2.core.OAuth2Error("invalid_token","expired",null))
                )
        );

        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer expired"))
                .andExpect(status().isUnauthorized());
    }

    // --- CORS (if you have them here too; otherwise you can keep them only in AuthIntegrationTest) ---
    @Test
    void corsPreflight_ShouldBeAllowed() throws Exception {
        mockMvc.perform(options("/api/me")
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "Authorization, Content-Type, X-CSRF-TOKEN"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"))
                .andExpect(header().string("Access-Control-Allow-Methods",
                        allOf(containsString("GET"),
                                containsString("POST"),
                                containsString("PUT"),
                                containsString("PATCH"),
                                containsString("DELETE"),
                                containsString("OPTIONS"))))
                .andExpect(header().string("Access-Control-Allow-Headers",
                        allOf(containsString("Authorization"),
                                containsString("Content-Type"),
                                containsString("X-CSRF-TOKEN"))));
    }

    // ---------------- Test Security layer for this slice ----------------
    @TestConfiguration
    @EnableMethodSecurity
    static class TestSecurityConfig {

        @Bean
        SecurityFilterChain testChain(HttpSecurity http, JwtAuthenticationConverter jwtAuthConverter) throws Exception {
            return http
                    .csrf(csrf -> csrf.disable())
                    // Enable CORS in slice test
                    .cors(Customizer.withDefaults())
                    // Explicitly set entry point/denied handler for Bearer tokens (401/403 instead of exception bubble-up)
                    .exceptionHandling(e -> e
                            .authenticationEntryPoint(new org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint())
                            .accessDeniedHandler(new org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler())
                    )
                    .authorizeHttpRequests(a -> a
                            // Allow all OPTIONS (preflight)
                            .requestMatchers(org.springframework.http.HttpMethod.OPTIONS, "/**").permitAll()
                            // Public routes
                            .requestMatchers("/api/public/**", "/actuator/health", "/actuator/info").permitAll()
                            .anyRequest().authenticated()
                    )
                    .oauth2ResourceServer(o -> o.jwt(j -> j.jwtAuthenticationConverter(jwtAuthConverter)))
                    .build();
        }

        // CORS configuration for preflight test
        @Bean
        org.springframework.web.cors.CorsConfigurationSource corsConfigurationSource() {
            var cfg = new org.springframework.web.cors.CorsConfiguration();
            cfg.setAllowedOrigins(java.util.List.of("http://localhost:3000"));
            cfg.setAllowedMethods(java.util.List.of("GET","POST","PUT","PATCH","DELETE","OPTIONS"));
            cfg.setAllowedHeaders(java.util.List.of("Authorization","Content-Type","X-CSRF-TOKEN"));
            cfg.setAllowCredentials(true);
            cfg.setMaxAge(3600L);

            var source = new org.springframework.web.cors.UrlBasedCorsConfigurationSource();
            source.registerCorsConfiguration("/**", cfg);
            return source;
        }

        // Mock decoder - used only in expired test
        @Bean @Primary
        JwtDecoder jwtDecoder() { return org.mockito.Mockito.mock(JwtDecoder.class); }
    }

}