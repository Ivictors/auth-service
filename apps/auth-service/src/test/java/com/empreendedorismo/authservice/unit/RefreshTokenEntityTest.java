package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.model.RefreshToken;
import com.empreendedorismo.authservice.model.User;
import com.empreendedorismo.authservice.model.User.DocumentType;
import com.empreendedorismo.authservice.model.User.Role;
import com.empreendedorismo.authservice.model.User.UserStatus;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("RefreshToken Entity Unit Tests")
class RefreshTokenEntityTest {

    @Test
    @DisplayName("shouldBuildRefreshTokenWithAllFields")
    void shouldBuildRefreshTokenWithAllFields() {
        // Validates that the builder maps every explicit field to the entity instance.
        UUID refreshTokenId = UUID.fromString("fb77375d-b6a5-420f-847f-1548b15da4a5");
        UUID userId = UUID.fromString("34181eab-c2e7-4285-8109-2ddc8bec8693");
        OffsetDateTime createdAt = OffsetDateTime.parse("2026-04-26T10:00:00Z");
        OffsetDateTime updatedAt = createdAt.plusMinutes(5);
        OffsetDateTime expiresAt = createdAt.plusDays(7);

        User user =
                User.builder()
                        .id(userId)
                        .name("Maria Silva")
                        .email("maria@example.com")
                        .passwordHash("$2a$12$hashedpassword")
                        .document("52998224725")
                        .documentType(DocumentType.CPF)
                        .phone("+5511999999999")
                        .role(Role.LOJISTA)
                        .status(UserStatus.ACTIVE)
                        .createdAt(createdAt)
                        .updatedAt(updatedAt)
                        .build();

        RefreshToken refreshToken =
                RefreshToken.builder()
                        .id(refreshTokenId)
                        .user(user)
                        .tokenHash("sha256-refresh-token")
                        .expiresAt(expiresAt)
                        .revoked(true)
                        .createdAt(createdAt)
                        .updatedAt(updatedAt)
                        .build();

        assertThat(refreshToken.getId()).isEqualTo(refreshTokenId);
        assertThat(refreshToken.getUser()).isEqualTo(user);
        assertThat(refreshToken.getTokenHash()).isEqualTo("sha256-refresh-token");
        assertThat(refreshToken.getExpiresAt()).isEqualTo(expiresAt);
        assertThat(refreshToken.isRevoked()).isTrue();
        assertThat(refreshToken.getCreatedAt()).isEqualTo(createdAt);
        assertThat(refreshToken.getUpdatedAt()).isEqualTo(updatedAt);
    }

    @Test
    @DisplayName("shouldDefaultRevokedToFalse")
    void shouldDefaultRevokedToFalse() {
        // Validates that new refresh tokens start active unless explicitly revoked.
        OffsetDateTime expiresAt = OffsetDateTime.parse("2026-05-03T10:00:00Z");

        User user =
                User.builder()
                        .id(UUID.fromString("34181eab-c2e7-4285-8109-2ddc8bec8693"))
                        .name("Maria Silva")
                        .email("maria@example.com")
                        .passwordHash("$2a$12$hashedpassword")
                        .document("52998224725")
                        .documentType(DocumentType.CPF)
                        .phone("+5511999999999")
                        .role(Role.LOJISTA)
                        .status(UserStatus.ACTIVE)
                        .build();

        RefreshToken refreshToken =
                RefreshToken.builder()
                        .user(user)
                        .tokenHash("sha256-refresh-token")
                        .expiresAt(expiresAt)
                        .build();

        assertThat(refreshToken.isRevoked()).isFalse();
    }
}
