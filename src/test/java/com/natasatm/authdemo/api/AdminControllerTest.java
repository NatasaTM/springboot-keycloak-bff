package com.natasatm.authdemo.api;

import com.natasatm.authdemo.util.TestJwtUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AdminController.class)
@ActiveProfiles("test")
class AdminControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @WithMockUser(authorities = "ROLE_ADMIN")
    void adminOnly_WithAdminRole_ShouldReturnOk() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    @WithMockUser(authorities = "ROLE_USER")
    void adminOnly_WithUserRole_ShouldReturnForbidden() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser
    void adminOnly_WithNoRoles_ShouldReturnForbidden() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminOnly_WithJwtToken_AdminRole_ShouldReturnOk() throws Exception {
        Jwt adminJwt = TestJwtUtils.createAdminJwt("admin-user");

        mockMvc.perform(get("/api/admin/only")
                        .with(jwt().jwt(adminJwt)))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    void adminOnly_WithJwtToken_UserRole_ShouldReturnForbidden() throws Exception {
        Jwt userJwt = TestJwtUtils.createUserJwt("regular-user");

        mockMvc.perform(get("/api/admin/only")
                        .with(jwt().jwt(userJwt)))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminOnly_WithJwtToken_MultipleRoles_ShouldReturnOk() throws Exception {
        Jwt multiRoleJwt = TestJwtUtils.createMultiRoleJwt("power-user", List.of("USER", "ADMIN"));

        mockMvc.perform(get("/api/admin/only")
                        .with(jwt().jwt(multiRoleJwt)))
                .andExpect(status().isOk())
                .andExpect(content().string("ok - admin"));
    }

    @Test
    void adminOnly_WithoutAuthentication_ShouldReturnUnauthorized() throws Exception {
        mockMvc.perform(get("/api/admin/only"))
                .andExpect(status().isUnauthorized());
    }
}
