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
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.hamcrest.Matchers.*;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;


@WebMvcTest(MeController.class)
@ActiveProfiles("test")
@Import({MeControllerTest.TestSecurityConfig.class, JwtRolesConfig.class})
class MeControllerTest {

    @Autowired
    private MockMvc mockMvc;

    // Koristimo pravi JwtDecoder bean iz TestSecurityConfig (mock), ali ovde ga eksplicitno “uhvatimo”
    @Autowired
    private JwtDecoder jwtDecoder;

    // Helper: brzo dodavanje ROLE_* preko spring-security-test jwt() post-processora
    private static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor withRole(String role) {
        return jwt().authorities(new SimpleGrantedAuthority("ROLE_" + role));
    }

    @BeforeEach
    void setupDecoder() {
        // Podrazumevano: ako test koristi .with(jwt()) (tj. bypassuje decoder), ovaj mock se ne koristi.
        // Ali za test expiriranog tokena koristimo Authorization header, pa će se ovaj mock zvati.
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
        // JWT koji nema role (npr. realm_access.roles = [])
        Jwt noRolesJwt = TestJwtUtils.createJwtWithRoles("no-roles", List.of());

        mockMvc.perform(get("/api/me").with(jwt().jwt(noRolesJwt)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("no-roles"))
                // 🔁 Očekujemo PRAZAN niz umesto “no value”
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles", hasSize(0)));
    }

    @Test
    void me_WithExpiredJwt_ShouldReturnUnauthorized() throws Exception {
        // Ne koristimo .with(jwt()), nego šaljemo Bearer i puštamo filtere da zovu decoder
        // Namestimo mock decoder da baci izuzetak za token "expired"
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

    // --- CORS (ako ih imaš i ovde; inače možeš zadržati samo u AuthIntegrationTest) ---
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

    // ---------------- Test Security sloj za ovaj slice ----------------
    @TestConfiguration
    @EnableMethodSecurity
    static class TestSecurityConfig {

        @Bean
        SecurityFilterChain testChain(HttpSecurity http, JwtAuthenticationConverter jwtAuthConverter) throws Exception {
            return http
                    .csrf(csrf -> csrf.disable())
                    // ⬇️ uključi CORS u slice testu
                    .cors(Customizer.withDefaults())
                    // ⬇️ eksplicitno postavi entry point/denied handler za Bearer tokene (401/403 umesto exception bubble-up)
                    .exceptionHandling(e -> e
                            .authenticationEntryPoint(new org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint())
                            .accessDeniedHandler(new org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler())
                    )
                    .authorizeHttpRequests(a -> a
                            // ⬇️ pusti sve OPTIONS (preflight)
                            .requestMatchers(org.springframework.http.HttpMethod.OPTIONS, "/**").permitAll()
                            // ⬇️ public rute
                            .requestMatchers("/api/public/**", "/actuator/health", "/actuator/info").permitAll()
                            .anyRequest().authenticated()
                    )
                    .oauth2ResourceServer(o -> o.jwt(j -> j.jwtAuthenticationConverter(jwtAuthConverter)))
                    .build();
        }

        // ⬇️ CORS konfiguracija za preflight test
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

        // Mock decoder – koristi se samo u expired testu
        @Bean @Primary
        JwtDecoder jwtDecoder() { return org.mockito.Mockito.mock(JwtDecoder.class); }
    }

}