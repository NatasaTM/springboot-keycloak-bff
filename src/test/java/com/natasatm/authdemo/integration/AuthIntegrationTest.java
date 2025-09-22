package com.natasatm.authdemo.integration;

import com.natasatm.authdemo.config.JwtRolesConfig;
import com.natasatm.authdemo.util.TestJwtUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration tests for authentication and authorization.
 * Tests complete API endpoints with mocked JWT tokens and real Spring Security configuration.
 * 
 * Verifies end-to-end functionality including:
 * - Public and protected endpoint access
 * - JWT token authentication and role-based authorization
 * - CORS configuration and preflight requests
 * - Actuator endpoints accessibility
 * - Multi-role user scenarios
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(JwtRolesConfig.class)
class AuthIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void publicPing_ShouldBeAccessibleWithoutAuth() throws Exception {
        mockMvc.perform(get("/api/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void me_WithValidJwt_ShouldReturnUserInfo() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("integration-user");

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(userJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("integration-user"))
                .andExpect(jsonPath("$.roles[0]").value("USER"));
    }

    @Test
    void adminOnly_WithAdminJwt_ShouldReturnOk() throws Exception {
        Jwt adminJwt = TestJwtUtils.createAdminJwt("admin-user");

        mockMvc.perform(get("/api/admin/only")
                        .with(withRole("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));

    }

    @Test
    void adminOnly_WithUserJwt_ShouldReturnForbidden() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("regular-user");

        mockMvc.perform(get("/api/admin/only")
                        .with(jwt().jwt(userJwt)))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminOnly_WithoutJwt_ShouldReturnUnauthorized() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void me_WithoutJwt_ShouldReturnUnauthorized() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void corsPreflight_ShouldBeAllowed() throws Exception {
        // Send all three required headers — Spring echoes the requested ones in Allow-Headers
        mockMvc.perform(options("/api/me")
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "Authorization, Content-Type, X-CSRF-TOKEN"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"))
                .andExpect(header().string("Access-Control-Allow-Methods",
                        allOf(
                                containsString("GET"),
                                containsString("POST"),
                                containsString("PUT"),
                                containsString("PATCH"),
                                containsString("DELETE"),
                                containsString("OPTIONS")
                        )))
                .andExpect(header().string("Access-Control-Allow-Headers",
                        allOf(
                                containsString("Authorization"),
                                containsString("Content-Type"),
                                containsString("X-CSRF-TOKEN")
                        )));
    }

    @Test
    void corsRequest_WithValidOrigin_ShouldIncludeCorsHeaders() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("cors-user");

        mockMvc.perform(get("/api/me")
                        .header("Origin", "http://localhost:3000")
                        .with(withRole("USER"))) // Added
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"));

    }

    @Test
    void corsRequest_WithInvalidOrigin_ShouldNotIncludeCorsHeaders() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("cors-user");

        mockMvc.perform(get("/api/me")
                        .header("Origin", "http://malicious-site.com")
                        .with(withRole("USER"))) // Can be without this, but it's OK this way too
                .andExpect(status().isForbidden()) // Changed from 200 to 403
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }

    @Test
    void actuatorHealth_ShouldBeAccessibleWithoutAuth() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk());
    }

    @Test
    void actuatorInfo_ShouldBeAccessibleWithoutAuth() throws Exception {
        // Note: for this test we expect 200 — that's why in SecurityConfig we allow /actuator/info:
        // .requestMatchers("/api/public/**", "/actuator/health", "/actuator/info").permitAll()
        mockMvc.perform(get("/actuator/info"))
                .andExpect(status().isOk());
    }

    @Test
    void multiRoleUser_ShouldAccessBothEndpoints() throws Exception {
        Jwt multiRoleJwt = TestJwtUtils.createMultiRoleJwt("power-user", List.of("USER", "ADMIN"));

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(multiRoleJwt)
                                .authorities(
                                        new SimpleGrantedAuthority("ROLE_USER"),
                                        new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", org.hamcrest.Matchers.containsInAnyOrder("USER", "ADMIN")));

        mockMvc.perform(get("/api/admin/only")
                        .with(jwt().jwt(multiRoleJwt)
                                .authorities(
                                        new SimpleGrantedAuthority("ROLE_USER"),
                                        new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));

    }

    private static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor withRole(String role) {
        return jwt().authorities(new SimpleGrantedAuthority("ROLE_" + role));
    }


}
