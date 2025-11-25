package com.example.gateway.controller;



import com.example.gateway.model.dto.AuthResponse;
import com.example.gateway.model.dto.LoginRequest;
import com.example.gateway.model.dto.RegisterRequest;
import com.example.gateway.security.JwtService;
import com.example.gateway.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final AuthService authService;

    // --------- REGISTRO ---------
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@RequestBody @Valid RegisterRequest request) {
        // continua usando sua lógica de registro no service
        AuthResponse response = authService.register(request);
        return ResponseEntity.ok(response);
    }

    // --------- LOGIN ---------
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody @Valid LoginRequest request) {

        // 1. Monta o token de autenticação com email + senha
        UsernamePasswordAuthenticationToken authToken =
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                );

        // 2. Delega autenticação para o Spring Security
        Authentication authentication = authenticationManager.authenticate(authToken);

        // 3. Pega o usuário autenticado
        UserDetails user = (UserDetails) authentication.getPrincipal();

        // 4. Descobre a ROLE do usuário (ex.: ROLE_ADMIN / ROLE_PROFESSOR)
        String role = user.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_USER");

        // 5. Gera o JWT já com a role como claim
        // (garante que a assinatura bate com a versão nova do JwtService)
        String token = jwtService.generateToken(user.getUsername(), role);

        // 6. Devolve o token no mesmo DTO que você já usa
        return ResponseEntity.ok(new AuthResponse(token));
    }
}
