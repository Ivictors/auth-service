package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.config.JwtProperties;
import com.empreendedorismo.authservice.model.User;
import com.empreendedorismo.authservice.model.User.Role;
import com.empreendedorismo.authservice.security.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("JwtService Unit Tests")
class JwtServiceTest {

    private JwtService jwtService;
    private KeyPair keyPair;
    private User user;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        keyPair = keyPairGenerator.generateKeyPair();

        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setPrivateKey(toPem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
        jwtProperties.setPublicKey(toPem("PUBLIC KEY", keyPair.getPublic().getEncoded()));
        jwtProperties.setAccessTokenExpiration(900);
        jwtProperties.setRefreshTokenExpiration(604800);
        jwtProperties.setReauthTokenExpiration(300);

        jwtService = new JwtService(jwtProperties);
        user =
                User.builder()
                        .id(UUID.fromString("d0a6d1f0-2ac4-4e1b-b6d4-d3fb8f8d8f11"))
                        .name("Maria Silva")
                        .email("maria@example.com")
                        .passwordHash("$2a$12$hashedpassword")
                        .document("52998224725")
                        .documentType(User.DocumentType.CPF)
                        .phone("+5511999999999")
                        .role(Role.LOJISTA)
                        .status(User.UserStatus.ACTIVE)
                        .build();
    }

    @Test
    @DisplayName("shouldGenerateAccessTokenWithCorrectClaims")
    void shouldGenerateAccessTokenWithCorrectClaims() {
        // Validates that access tokens carry the token type and role claims.
        String token = jwtService.generateAccessToken(user);

        Claims claims = parseClaims(token);

        assertThat(token).isNotBlank();
        assertThat(claims.get("type", String.class)).isEqualTo("access");
        assertThat(claims.get("role", String.class)).isEqualTo("LOJISTA");
    }

    @Test
    @DisplayName("shouldSetAccessTokenExpirationTo15Minutes")
    void shouldSetAccessTokenExpirationTo15Minutes() {
        // Validates that access tokens expire exactly 15 minutes after issuance.
        String token = jwtService.generateAccessToken(user);

        Claims claims = parseClaims(token);
        Duration ttl =
                Duration.between(
                        claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant());

        assertThat(ttl).isEqualTo(Duration.ofMinutes(15));
    }

    @Test
    @DisplayName("shouldSetAccessTokenSubjectToUserId")
    void shouldSetAccessTokenSubjectToUserId() {
        // Validates that the token subject is the authenticated user id.
        String token = jwtService.generateAccessToken(user);

        Claims claims = parseClaims(token);

        assertThat(claims.getSubject()).isEqualTo(user.getId().toString());
    }

    @Test
    @DisplayName("shouldIncludeRoleClaimInAccessToken")
    void shouldIncludeRoleClaimInAccessToken() {
        // Validates that access tokens expose the user's role for authorization decisions.
        String token = jwtService.generateAccessToken(user);

        Claims claims = parseClaims(token);

        assertThat(claims.get("role", String.class)).isEqualTo(user.getRole().name());
    }

    @Test
    @DisplayName("shouldSignAccessTokenWithRS256")
    void shouldSignAccessTokenWithRS256() {
        // Validates that access tokens are signed with the expected asymmetric algorithm.
        String token = jwtService.generateAccessToken(user);

        String algorithm =
                Jwts.parser()
                        .verifyWith(keyPair.getPublic())
                        .build()
                        .parseSignedClaims(token)
                        .getHeader()
                        .getAlgorithm();

        assertThat(algorithm).isEqualTo("RS256");
    }

    @Test
    @DisplayName("shouldGenerateRefreshTokenWithCorrectClaims")
    void shouldGenerateRefreshTokenWithCorrectClaims() {
        // Validates that refresh tokens identify the subject and carry the refresh token type.
        String token = jwtService.generateRefreshToken(user);

        Claims claims = parseClaims(token);

        assertThat(token).isNotBlank();
        assertThat(claims.getSubject()).isEqualTo(user.getId().toString());
        assertThat(claims.get("type", String.class)).isEqualTo("refresh");
    }

    @Test
    @DisplayName("shouldSetRefreshTokenExpirationTo7Days")
    void shouldSetRefreshTokenExpirationTo7Days() {
        // Validates that refresh tokens expire exactly seven days after issuance.
        String token = jwtService.generateRefreshToken(user);

        Claims claims = parseClaims(token);
        Duration ttl =
                Duration.between(
                        claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant());

        assertThat(ttl).isEqualTo(Duration.ofDays(7));
    }

    @Test
    @DisplayName("shouldValidateValidToken")
    void shouldValidateValidToken() {
        // Validates that a freshly issued access token is accepted as valid.
        String token = jwtService.generateAccessToken(user);

        boolean valid = jwtService.isTokenValid(token);

        assertThat(valid).isTrue();
    }

    @Test
    @DisplayName("shouldRejectExpiredToken")
    void shouldRejectExpiredToken() {
        // Validates that expired tokens are rejected by the validator.
        Instant now = Instant.now();
        String expiredToken =
                Jwts.builder()
                        .subject(user.getId().toString())
                        .claim("type", "access")
                        .issuedAt(Date.from(now.minusSeconds(901)))
                        .expiration(Date.from(now.minusSeconds(1)))
                        .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                        .compact();

        boolean valid = jwtService.isTokenValid(expiredToken);

        assertThat(valid).isFalse();
    }

    @Test
    @DisplayName("shouldRejectTokenWithInvalidSignature")
    void shouldRejectTokenWithInvalidSignature() throws Exception {
        // Validates that tokens signed with a different private key are rejected.
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair otherKeyPair = keyPairGenerator.generateKeyPair();

        Instant now = Instant.now();
        String forgedToken =
                Jwts.builder()
                        .subject(user.getId().toString())
                        .claim("type", "access")
                        .issuedAt(Date.from(now))
                        .expiration(Date.from(now.plusSeconds(900)))
                        .signWith(otherKeyPair.getPrivate(), Jwts.SIG.RS256)
                        .compact();

        boolean valid = jwtService.isTokenValid(forgedToken);

        assertThat(valid).isFalse();
    }

    @Test
    @DisplayName("shouldExtractUserIdFromToken")
    void shouldExtractUserIdFromToken() {
        // Validates that the service can recover the subject identifier from a valid token.
        String token = jwtService.generateAccessToken(user);

        String userId = jwtService.getUserIdFromToken(token);

        assertThat(userId).isEqualTo(user.getId().toString());
    }

    @Test
    @DisplayName("shouldGenerateReauthTokenWith5MinExpiration")
    void shouldGenerateReauthTokenWith5MinExpiration() {
        // Validates that reauthentication tokens last five minutes and are tagged correctly.
        String token = jwtService.generateReauthToken(user);

        Claims claims = parseClaims(token);
        Duration ttl =
                Duration.between(
                        claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant());

        assertThat(claims.get("type", String.class)).isEqualTo("reauth");
        assertThat(ttl).isEqualTo(Duration.ofMinutes(5));
    }

    private Claims parseClaims(String token) {
        return Jwts.parser()
                .verifyWith(keyPair.getPublic())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private String toPem(String type, byte[] encodedKey) {
        String base64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(encodedKey);
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----";
    }
}
