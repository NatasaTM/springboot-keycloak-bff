package com.natasatm.authdemo.config;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;


/**
 * @author Natasa Todorov Markovic
 *  Security configuration for the demo API.
 *   📌 Notes for future:
 *   - CSRF is currently disabled because we only expose GET endpoints.
 *     Enable CSRF (token or Origin/Referer check) as soon as you add POST/PUT/DELETE.
 *   - If you use HttpOnly cookies across domains → CSRF protection is mandatory.
 *
 *   - Keep CORS allowed-origins precise (never use "*" with cookies).
 */


@Configuration
@EnableMethodSecurity(prePostEnabled = true) // enables @PreAuthorize / @PostAuthorize
@RequiredArgsConstructor
public class SecurityConfig {

    // List of allowed frontend origins (injected from application.yml / env variable)
    @Value("${app.cors.allowed-origins}")
    private List<String> allowedOrigins;

    private final JwtAuthenticationConverter jwtAuthConverter;


    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // For now CSRF is disabled because we only expose GET endpoints.
                // ⚠️ IMPORTANT: Enable CSRF (token or Origin/Referer check) when you add POST/PUT/DELETE,
                // especially if you use cookies for authentication across domains.
                .csrf(csrf -> csrf.disable())

                // Enable CORS with configuration defined below (corsConfigurationSource())
                .cors(Customizer.withDefaults())

                // Authorization rules
                .authorizeHttpRequests(auth -> auth
                        // Public endpoints (no authentication required)
                        .requestMatchers("/api/public/**", "/actuator/health", "/actuator/info").permitAll()
                        // Everything else requires a valid JWT access token
                        .anyRequest().authenticated()
                )

                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthConverter)));

        return http.build();
    }

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration cfg = new CorsConfiguration();

        // Which frontend origins are allowed to call this API
        // Example: http://localhost:3000 for local Next.js dev, or your Vercel domain in prod
        cfg.setAllowedOrigins(allowedOrigins);

        // Which HTTP methods are allowed
        cfg.setAllowedMethods(List.of("GET","POST","PUT","PATCH","DELETE","OPTIONS"));

        // Which headers are allowed from the frontend
        cfg.setAllowedHeaders(List.of("Authorization","Content-Type","X-CSRF-TOKEN"));

        // Allow credentials (cookies) to be included in cross-origin requests
        cfg.setAllowCredentials(true);

        // How long the preflight (OPTIONS) response can be cached by the browser (in seconds)
        cfg.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cfg);
        return source;
    }



}
