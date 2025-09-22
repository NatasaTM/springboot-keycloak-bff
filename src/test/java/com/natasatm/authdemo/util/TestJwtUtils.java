package com.natasatm.authdemo.util;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Utility class for creating test JWT tokens in unit and integration tests.
 * 
 * Provides convenient methods to create JWT tokens with different roles and scenarios:
 * - Single role tokens (ADMIN, USER)
 * - Multi-role tokens
 * - Expired tokens for testing authentication failures
 * - Tokens with custom claims and timing
 * 
 * All tokens are created with test issuer and audience for consistency across tests.
 */
public class TestJwtUtils {

    private TestJwtUtils() {
        // Utility class
    }

    /**
     * Creates a JWT token with the specified roles for testing.
     */
    public static Jwt createJwtWithRoles(String subject, List<String> roles) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(3600); // 1 hour

        Map<String, Object> claims = Map.of(
                JwtClaimNames.SUB, subject,
                JwtClaimNames.ISS, "http://localhost:8080/realms/test",
                JwtClaimNames.AUD, "test-client",
                JwtClaimNames.IAT, now,
                JwtClaimNames.EXP, expiresAt,
                "preferred_username", subject,
                "email", subject + "@test.com",
                "realm_access", Map.of("roles", roles)
        );

        return Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .header("typ", "JWT")
                .claims(c -> c.putAll(claims))
                .issuedAt(now)
                .expiresAt(expiresAt)
                .build();
    }

    /**
     * Creates a JWT token with admin role for testing.
     */
    public static Jwt createAdminJwt(String subject) {
        return createJwtWithRoles(subject, List.of("ADMIN"));
    }

    /**
     * Creates a JWT token with user role for testing.
     */
    public static Jwt createUserJwt(String subject) {
        return createJwtWithRoles(subject, List.of("USER"));
    }

    /**
     * Creates a JWT token with multiple roles for testing.
     */
    public static Jwt createMultiRoleJwt(String subject, List<String> roles) {
        return createJwtWithRoles(subject, roles);
    }

    /**
     * Creates an expired JWT token for testing.
     */
    public static Jwt createExpiredJwt(String subject, List<String> roles) {
        Instant now = Instant.now();
        Instant expiredAt = now.minusSeconds(3600); // 1 hour ago

        Map<String, Object> claims = Map.of(
                JwtClaimNames.SUB, subject,
                JwtClaimNames.ISS, "http://localhost:8080/realms/test",
                JwtClaimNames.AUD, "test-client",
                JwtClaimNames.IAT, now.minusSeconds(7200),
                JwtClaimNames.EXP, expiredAt,
                "preferred_username", subject,
                "email", subject + "@test.com",
                "realm_access", Map.of("roles", roles)
        );

        return Jwt.withTokenValue("expired-token")
                .header("alg", "RS256")
                .header("typ", "JWT")
                .claims(c -> c.putAll(claims))
                .issuedAt(now.minusSeconds(7200))
                .expiresAt(expiredAt)
                .build();
    }
}
