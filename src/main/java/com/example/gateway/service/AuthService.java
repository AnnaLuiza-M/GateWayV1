package com.example.gateway.service;

import com.example.gateway.model.dto.AuthResponse;
import com.example.gateway.model.dto.LoginRequest;
import com.example.gateway.model.dto.RegisterRequest;
import com.example.gateway.model.entities.User;
import com.example.gateway.model.enums.Role;
import com.example.gateway.model.repository.UserRepository;
import com.example.gateway.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email já cadastrado");
        }

        User user = User.builder()
                .name(request.getName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.USER) // ou PROFESSOR / ADMIN, conforme sua regra
                .build();

        userRepository.save(user);

        // pega o nome da role do enum: USER / ADMIN / ...
        String roleName = user.getRole().name();
        String token = jwtService.generateToken(user.getEmail(), roleName);

        return new AuthResponse(token);
    }

    public AuthResponse login(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("Credenciais inválidas"));

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Credenciais inválidas");
        }

        String roleName = user.getRole().name();
        String token = jwtService.generateToken(user.getEmail(), roleName);

        return new AuthResponse(token);
    }
}
