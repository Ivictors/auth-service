package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.model.User;
import com.empreendedorismo.authservice.model.User.DocumentType;
import com.empreendedorismo.authservice.model.User.Role;
import com.empreendedorismo.authservice.model.User.UserStatus;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayName("User Entity Tests")
class UserEntityTest {

    @Nested
    @DisplayName("User Builder")
    class UserBuilder {

        @Test
        @DisplayName("should build user with all fields")
        void shouldBuildUserWithAllFields() {
            UUID id = UUID.randomUUID();
            OffsetDateTime now = OffsetDateTime.now();

            User user =
                    User.builder()
                            .id(id)
                            .name("Maria Silva")
                            .email("maria@example.com")
                            .passwordHash("$2a$12$hashed")
                            .document("52998224725")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999999")
                            .role(Role.LOJISTA)
                            .status(UserStatus.ACTIVE)
                            .createdAt(now)
                            .updatedAt(now)
                            .build();

            assertThat(user.getId()).isEqualTo(id);
            assertThat(user.getName()).isEqualTo("Maria Silva");
            assertThat(user.getEmail()).isEqualTo("maria@example.com");
            assertThat(user.getPasswordHash()).isEqualTo("$2a$12$hashed");
            assertThat(user.getDocument()).isEqualTo("52998224725");
            assertThat(user.getDocumentType()).isEqualTo(DocumentType.CPF);
            assertThat(user.getPhone()).isEqualTo("+5511999999999");
            assertThat(user.getRole()).isEqualTo(Role.LOJISTA);
            assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
        }

        @Test
        @DisplayName("should default status to ACTIVE")
        void shouldDefaultStatusToActive() {
            User user =
                    User.builder()
                            .name("Test")
                            .email("test@test.com")
                            .passwordHash("hash")
                            .document("52998224725")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999999")
                            .role(Role.CLIENTE)
                            .build();

            assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
        }
    }

    @Nested
    @DisplayName("User Enums")
    class UserEnums {

        @Test
        @DisplayName("Role should have LOJISTA, CLIENTE, ADMIN")
        void shouldHaveAllRoles() {
            Role[] roles = Role.values();

            assertThat(roles).containsExactly(Role.LOJISTA, Role.CLIENTE, Role.ADMIN);
        }

        @Test
        @DisplayName("DocumentType should have CPF, CNPJ")
        void shouldHaveAllDocumentTypes() {
            DocumentType[] types = DocumentType.values();

            assertThat(types).containsExactly(DocumentType.CPF, DocumentType.CNPJ);
        }

        @Test
        @DisplayName("UserStatus should have ACTIVE, SUSPENDED, DELETED")
        void shouldHaveAllStatuses() {
            UserStatus[] statuses = UserStatus.values();

            assertThat(statuses)
                    .containsExactly(UserStatus.ACTIVE, UserStatus.SUSPENDED, UserStatus.DELETED);
        }
    }

    @Nested
    @DisplayName("User Status Transition")
    class UserStatusTransition {

        @Test
        @DisplayName("should change user status from ACTIVE to SUSPENDED")
        void shouldChangeStatusFromActiveToSuspended() {
            User user =
                    User.builder()
                            .name("Test")
                            .email("test@test.com")
                            .passwordHash("hash")
                            .document("52998224725")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999999")
                            .role(Role.LOJISTA)
                            .status(UserStatus.ACTIVE)
                            .build();

            user.setStatus(UserStatus.SUSPENDED);

            assertThat(user.getStatus()).isEqualTo(UserStatus.SUSPENDED);
        }

        @Test
        @DisplayName("should change user status from SUSPENDED to DELETED")
        void shouldChangeStatusFromSuspendedToDeleted() {
            User user =
                    User.builder()
                            .name("Test")
                            .email("test@test.com")
                            .passwordHash("hash")
                            .document("52998224725")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999999")
                            .role(Role.LOJISTA)
                            .status(UserStatus.SUSPENDED)
                            .build();

            user.setStatus(UserStatus.DELETED);

            assertThat(user.getStatus()).isEqualTo(UserStatus.DELETED);
        }
    }
}
