package com.natasatm.authdemo.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.LinkedHashMap;
import java.util.List;


/**
 * @author Natasa Todorov Markovic
 * Security configuration for the demo API.
 *  Stateless Bearer auth behind a Next.js BFF.
 *  JSON 401/403 responses (clean for BFF/SSR).
 *  CORS kept configurable; can be tightened for strict BFF.
 */


@Configuration
@EnableMethodSecurity(prePostEnabled = true) // enables @PreAuthorize / @PostAuthorize
@RequiredArgsConstructor
public class SecurityConfig {

    @Value("${app.cors.allowed-origins}")
    private List<String> allowedOrigins;

    private final JwtAuthenticationConverter jwtAuthConverter;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // Stateless API: no CSRF token needed for Bearer auth.
                .csrf(csrf -> csrf.disable())

                // CORS settings below (optional for strict BFF; see bean).
                .cors(Customizer.withDefaults())

                // Authorization rules
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/public/**", "/actuator/health", "/actuator/info").permitAll()
                        .anyRequest().authenticated()
                )

                // NEW: Consistent JSON for 401/403 (nice for BFF & SSR)
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(jsonAuthEntryPoint())   // 401
                        .accessDeniedHandler(jsonAccessDeniedHandler())   // 403
                )

                // JWT resource server using Keycloak issuer
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthConverter))
                );

        return http.build();
    }

    // --- JSON 401/403 handlers (NEW) -----------------------------------------

    @Bean
    AuthenticationEntryPoint jsonAuthEntryPoint() {
        return (request, response, ex) -> {
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            var body = new LinkedHashMap<String, Object>();
            body.put("error", "unauthorized");
            body.put("message", ex.getMessage());
            body.put("path", request.getRequestURI());
            new ObjectMapper().writeValue(response.getOutputStream(), body);
        };
    }

    @Bean
    AccessDeniedHandler jsonAccessDeniedHandler() {
        return (request, response, ex) -> {
            response.setStatus(HttpStatus.FORBIDDEN.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            var body = new LinkedHashMap<String, Object>();
            body.put("error", "forbidden");
            body.put("message", ex.getMessage());
            body.put("path", request.getRequestURI());
            new ObjectMapper().writeValue(response.getOutputStream(), body);
        };
    }

    // --- CORS (keep or tighten) ----------------------------------------------
    // For strict BFF (browser never calls SB directly), you can:
    // - setAllowCredentials(false)
    // - restrict methods to what you actually expose (GET/OPTIONS now)
    // Or even remove CORS entirely.

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration cfg = new CorsConfiguration();

        // Frontend origins (useful only if browser calls SB directly)
        cfg.setAllowedOrigins(allowedOrigins);

        // If strict BFF and only GETs are exposed right now:
        cfg.setAllowedMethods(List.of("GET", "OPTIONS"));
        // If you later expose writes directly to SB from the browser, switch to:
        // cfg.setAllowedMethods(List.of("GET","POST","PUT","PATCH","DELETE","OPTIONS"));

        cfg.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-CSRF-TOKEN"));

        // Strict BFF: no browser cookies to SB → false
        cfg.setAllowCredentials(false);

        cfg.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cfg);
        return source;
    }
}
