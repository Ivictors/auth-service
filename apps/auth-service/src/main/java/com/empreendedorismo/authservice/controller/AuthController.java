package com.empreendedorismo.authservice.controller;

import com.empreendedorismo.authservice.dto.AuthResponse;
import com.empreendedorismo.authservice.dto.LoginRequest;
import com.empreendedorismo.authservice.dto.ReauthResponse;
import com.empreendedorismo.authservice.dto.ReauthenticateRequest;
import com.empreendedorismo.authservice.dto.RefreshRequest;
import com.empreendedorismo.authservice.dto.RegisterRequest;
import com.empreendedorismo.authservice.dto.TokenResponse;
import com.empreendedorismo.authservice.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        TokenResponse response = authService.login(request);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        TokenResponse response = authService.refresh(request);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/reauthenticate")
    public ResponseEntity<ReauthResponse> reauthenticate(
            @Valid @RequestBody ReauthenticateRequest request) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String userId = (String) authentication.getPrincipal();
        ReauthResponse response = authService.reauthenticate(userId, request);
        return ResponseEntity.ok(response);
    }
}
