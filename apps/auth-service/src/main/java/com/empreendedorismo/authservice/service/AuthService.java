package com.empreendedorismo.authservice.service;

import com.empreendedorismo.authservice.config.JwtProperties;
import com.empreendedorismo.authservice.dto.AuthResponse;
import com.empreendedorismo.authservice.dto.LoginRequest;
import com.empreendedorismo.authservice.dto.ReauthResponse;
import com.empreendedorismo.authservice.dto.ReauthenticateRequest;
import com.empreendedorismo.authservice.dto.RefreshRequest;
import com.empreendedorismo.authservice.dto.RegisterRequest;
import com.empreendedorismo.authservice.dto.TokenResponse;
import com.empreendedorismo.authservice.exception.BusinessException;
import com.empreendedorismo.authservice.model.RefreshToken;
import com.empreendedorismo.authservice.model.User;
import com.empreendedorismo.authservice.model.User.DocumentType;
import com.empreendedorismo.authservice.model.User.Role;
import com.empreendedorismo.authservice.model.User.UserStatus;
import com.empreendedorismo.authservice.repository.RefreshTokenRepository;
import com.empreendedorismo.authservice.repository.UserRepository;
import com.empreendedorismo.authservice.security.JwtService;
import com.empreendedorismo.authservice.validator.CnpjValidator;
import com.empreendedorismo.authservice.validator.CpfValidator;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final CpfValidator cpfValidator;
    private final CnpjValidator cnpjValidator;
    private final JwtProperties jwtProperties;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            CpfValidator cpfValidator,
            CnpjValidator cnpjValidator,
            JwtProperties jwtProperties) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.cpfValidator = cpfValidator;
        this.cnpjValidator = cnpjValidator;
        this.jwtProperties = jwtProperties;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        validateDocument(request.getDocument(), request.getDocumentType());
        validateUniqueness(request.getEmail(), request.getDocument());

        User user =
                User.builder()
                        .name(request.getName())
                        .email(request.getEmail())
                        .passwordHash(passwordEncoder.encode(request.getPassword()))
                        .document(request.getDocument())
                        .documentType(DocumentType.valueOf(request.getDocumentType()))
                        .phone(request.getPhone())
                        .role(Role.valueOf(request.getRole()))
                        .status(UserStatus.ACTIVE)
                        .build();

        User savedUser = userRepository.save(user);
        String accessToken = jwtService.generateAccessToken(savedUser);
        String refreshTokenStr = jwtService.generateRefreshToken(savedUser);

        persistRefreshToken(savedUser, refreshTokenStr);

        AuthResponse response = new AuthResponse();
        response.setId(savedUser.getId());
        response.setName(savedUser.getName());
        response.setEmail(savedUser.getEmail());
        response.setRole(savedUser.getRole().name());
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshTokenStr);
        response.setExpiresIn((int) jwtProperties.getAccessTokenExpiration());
        return response;
    }

    @Transactional
    public TokenResponse login(LoginRequest request) {
        User user =
                userRepository
                        .findByEmail(request.getEmail())
                        .orElseThrow(
                                () ->
                                        new BusinessException(
                                                "INVALID_CREDENTIALS",
                                                "Invalid email or password",
                                                401));

        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException("ACCOUNT_SUSPENDED", "Account is suspended", 403);
        }
        if (user.getStatus() == UserStatus.DELETED) {
            throw new BusinessException("ACCOUNT_DELETED", "Account has been deleted", 403);
        }
        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw new BusinessException("INVALID_CREDENTIALS", "Invalid email or password", 401);
        }

        String accessToken = jwtService.generateAccessToken(user);
        String refreshTokenStr = jwtService.generateRefreshToken(user);

        persistRefreshToken(user, refreshTokenStr);

        TokenResponse response = new TokenResponse();
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshTokenStr);
        response.setExpiresIn((int) jwtProperties.getAccessTokenExpiration());
        return response;
    }

    @Transactional
    public TokenResponse refresh(RefreshRequest request) {
        String tokenValue = request.getRefreshToken();

        if (!jwtService.isTokenValid(tokenValue)) {
            throw new BusinessException("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401);
        }

        String hashedToken = hashToken(tokenValue);
        RefreshToken storedToken =
                refreshTokenRepository
                        .findByTokenHash(hashedToken)
                        .orElseThrow(
                                () ->
                                        new BusinessException(
                                                "INVALID_REFRESH_TOKEN",
                                                "Invalid refresh token",
                                                401));
        if (storedToken.isRevoked()) {
            throw new BusinessException(
                    "REVOKED_REFRESH_TOKEN", "Refresh token has been revoked", 401);
        }

        User user = storedToken.getUser();
        if (user.getStatus() == UserStatus.DELETED) {
            throw new BusinessException("ACCOUNT_DELETED", "Account has been deleted", 403);
        }

        storedToken.setRevoked(true);
        refreshTokenRepository.save(storedToken);

        String newAccessToken = jwtService.generateAccessToken(user);
        String newRefreshToken = jwtService.generateRefreshToken(user);

        persistRefreshToken(user, newRefreshToken);

        TokenResponse response = new TokenResponse();
        response.setAccessToken(newAccessToken);
        response.setRefreshToken(newRefreshToken);
        response.setExpiresIn((int) jwtProperties.getAccessTokenExpiration());
        return response;
    }

    @Transactional
    public ReauthResponse reauthenticate(String userId, ReauthenticateRequest request) {
        User user =
                userRepository
                        .findById(UUID.fromString(userId))
                        .orElseThrow(
                                () ->
                                        new BusinessException(
                                                "INVALID_CREDENTIALS", "User not found", 401));

        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException("ACCOUNT_SUSPENDED", "Account is suspended", 403);
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw new BusinessException("INVALID_CREDENTIALS", "Invalid password", 401);
        }

        String reauthToken = jwtService.generateReauthToken(user);

        ReauthResponse response = new ReauthResponse();
        response.setReauthToken(reauthToken);
        response.setExpiresIn((int) jwtProperties.getReauthTokenExpiration());
        return response;
    }

    @Transactional
    public void logout(String userId) {
        refreshTokenRepository.revokeAllByUserId(UUID.fromString(userId));
    }

    private void persistRefreshToken(User user, String refreshTokenStr) {
        RefreshToken refreshToken =
                RefreshToken.builder()
                        .user(user)
                        .tokenHash(hashToken(refreshTokenStr))
                        .expiresAt(
                                OffsetDateTime.now()
                                        .plusSeconds(jwtProperties.getRefreshTokenExpiration()))
                        .revoked(false)
                        .createdAt(OffsetDateTime.now())
                        .updatedAt(OffsetDateTime.now())
                        .build();
        refreshTokenRepository.save(refreshToken);
    }

    private String hashToken(String token) {
        try {
            byte[] hash =
                    MessageDigest.getInstance("SHA-256")
                            .digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private void validateDocument(String document, String documentType) {
        if (documentType == null || (!"CPF".equals(documentType) && !"CNPJ".equals(documentType))) {
            throw new BusinessException("VALIDATION_ERROR", "Document type is required", 400);
        }
        if ("CPF".equals(documentType)) {
            if (!cpfValidator.isValid(document)) {
                throw new BusinessException("INVALID_CPF", "Invalid CPF check digits", 400);
            }
        } else if ("CNPJ".equals(documentType)) {
            if (!cnpjValidator.isValid(document)) {
                throw new BusinessException("INVALID_CNPJ", "Invalid CNPJ check digits", 400);
            }
        }
    }

    private void validateUniqueness(String email, String document) {
        if (userRepository.findByEmail(email).isPresent()) {
            throw new BusinessException("DUPLICATE_EMAIL", "Email already registered", 409);
        }
        if (userRepository.findByDocument(document).isPresent()) {
            throw new BusinessException("DUPLICATE_DOCUMENT", "Document already registered", 409);
        }
    }
}
