package com.natasatm.authdemo.security;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import static org.mockito.Mockito.mock;

/**
 * Test configuration to mock JWT decoder for integration tests.
 * This prevents the need for a real Keycloak instance during testing.
 * 
 * The mocked JwtDecoder allows tests to control JWT validation behavior
 * without requiring actual OAuth2 provider setup. This makes tests faster
 * and more reliable by eliminating external dependencies.
 */
@TestConfiguration
public class SecurityTestConfiguration {

    @Bean
    @Primary
    public JwtDecoder jwtDecoder() {
        return mock(JwtDecoder.class);
    }
}
