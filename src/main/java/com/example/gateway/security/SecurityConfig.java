package com.example.gateway.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // expõe AuthenticationManager (caso queira usar no AuthController)
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .authorizeHttpRequests(auth -> auth
                        // públicos
                        .requestMatchers("/auth/**").permitAll()
                        .requestMatchers("/actuator/**").permitAll()

                        // regras por ROLE
                        .requestMatchers(HttpMethod.GET, "/professores/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")
                        .requestMatchers(HttpMethod.POST, "/professores/**")
                        .hasRole("ADMIN")

                        .requestMatchers(HttpMethod.GET, "/livros/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")
                        .requestMatchers(HttpMethod.POST, "/livros/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")

                        .requestMatchers(HttpMethod.GET, "/api/cursos/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/cursos/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")


                        .requestMatchers(HttpMethod.GET, "/api/disciplinas/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/disciplinas/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")


                        .requestMatchers(HttpMethod.GET, "/api/matriz/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/matriz/**")
                        .hasAnyRole("PROFESSOR", "ADMIN")





                        // qualquer outra rota autenticada
                        .anyRequest().authenticated()
                )
                // injeta filtro JWT antes do filtro de username/senha
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
