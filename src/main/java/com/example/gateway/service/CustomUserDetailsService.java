package com.example.gateway.service;


import com.example.gateway.model.entities.User;
import com.example.gateway.model.enums.Role;
import com.example.gateway.model.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.List;


@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    /**
     * Aqui vamos tratar "username" como sendo o EMAIL.
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // 1. Busca usuário pelo e-mail (username = e-mail)
        User user = userRepository.findByEmail(username)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "Usuário não encontrado com e-mail: " + username
                ));

        // 2. Monta as authorities (roles)
        // Se seu enum Role for algo como USER / ADMIN, o hasRole("ADMIN")
        // espera "ROLE_ADMIN", então prefixamos com "ROLE_".
        Collection<? extends GrantedAuthority> authorities =
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name()));

        // 3. Retorna um UserDetails que o Spring entende
        return new org.springframework.security.core.userdetails.User(
                user.getEmail(),          // username (aqui usamos o e-mail)
                user.getPassword(),       // senha já criptografada (BCrypt)
                authorities               // roles do usuário
        );
    }
}
