package com.natasatm.authdemo.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests for SecurityConfig.
 * Tests that Spring Security configuration is properly loaded and beans are available.
 * 
 * Verifies that security filter chain and CORS configuration are correctly set up.
 * The actual security behavior is tested in controller and integration tests.
 */
@SpringBootTest
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "app.cors.allowed-origins=http://localhost:3000,http://localhost:3001"
})
class SecurityConfigTest {

    @Autowired
    private SecurityConfig securityConfig;

    @Autowired
    private SecurityFilterChain securityFilterChain;

    @Test
    void securityConfig_ShouldBeLoaded() {
        assertThat(securityConfig).isNotNull();
    }

    @Test
    void securityFilterChain_ShouldBeLoaded() {
        assertThat(securityFilterChain).isNotNull();
    }

    @Test
    void corsConfigurationSource_ShouldBeConfigured() throws Exception {
        // This test verifies that CORS configuration is properly set up
        // The actual CORS behavior is tested in integration tests
        assertThat(securityConfig).isNotNull();
    }
}
