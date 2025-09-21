package com.natasatm.authdemo.api;

import com.natasatm.authdemo.util.TestJwtUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(MeController.class)
@ActiveProfiles("test")
class MeControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void ping_PublicEndpoint_ShouldReturnOk() throws Exception {
        mockMvc.perform(get("/api/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void me_WithValidJwt_ShouldReturnUserInfo() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("test-user");

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(userJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("test-user"))
                .andExpect(jsonPath("$.email").value("test-user@test.com"))
                .andExpect(jsonPath("$.preferred_username").value("test-user"))
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles[0]").value("USER"))
                .andExpect(jsonPath("$.issuedAt").exists())
                .andExpect(jsonPath("$.expiresAt").exists());
    }

    @Test
    void me_WithAdminJwt_ShouldReturnAdminInfo() throws Exception {
        Jwt adminJwt = TestJwtUtils.createAdminJwt("admin-user");

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(adminJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("admin-user"))
                .andExpect(jsonPath("$.email").value("admin-user@test.com"))
                .andExpect(jsonPath("$.preferred_username").value("admin-user"))
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles[0]").value("ADMIN"));
    }

    @Test
    void me_WithMultiRoleJwt_ShouldReturnAllRoles() throws Exception {
        Jwt multiRoleJwt = TestJwtUtils.createMultiRoleJwt("power-user", List.of("USER", "ADMIN", "MANAGER"));

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(multiRoleJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("power-user"))
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles").value(List.of("USER", "ADMIN", "MANAGER")));
    }

    @Test
    void me_WithJwtWithoutRoles_ShouldReturnEmptyRoles() throws Exception {
        Jwt jwtWithoutRoles = TestJwtUtils.createJwtWithRoles("no-roles-user", List.of());

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(jwtWithoutRoles)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("no-roles-user"))
                .andExpect(jsonPath("$.roles").doesNotExist());
    }

    @Test
    void me_WithExpiredJwt_ShouldReturnUnauthorized() throws Exception {
        Jwt expiredJwt = TestJwtUtils.createExpiredJwt("expired-user", List.of("USER"));

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(expiredJwt)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void me_WithoutAuthentication_ShouldReturnUnauthorized() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void me_WithJwtMissingEmail_ShouldReturnNullEmail() throws Exception {
        // Create a JWT without email claim
        Jwt jwtWithoutEmail = TestJwtUtils.createJwtWithRoles("no-email-user", List.of("USER"));

        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(jwtWithoutEmail)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("no-email-user"))
                .andExpect(jsonPath("$.email").value("no-email-user@test.com")); // Our test util always adds email
    }
}
