package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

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
import com.empreendedorismo.authservice.service.AuthService;
import com.empreendedorismo.authservice.validator.CnpjValidator;
import com.empreendedorismo.authservice.validator.CpfValidator;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
@DisplayName("AuthService Unit Tests")
class AuthServiceTest {

    private static final String REFRESH_TOKEN_HASH =
            "0d9da3cc1f5e92ecbbb2c0aab31c4dfb9a9fcea5ee02a24a0dd47746ddb3af66";

    @Mock private UserRepository userRepository;

    @Mock private PasswordEncoder passwordEncoder;

    @Mock private JwtService jwtService;

    @Mock private RefreshTokenRepository refreshTokenRepository;

    @Mock private CpfValidator cpfValidator;

    @Mock private CnpjValidator cnpjValidator;

    @Mock private JwtProperties jwtProperties;

    @InjectMocks private AuthService authService;

    private RegisterRequest registerRequest;

    @BeforeEach
    void setUp() {
        registerRequest = new RegisterRequest();
        registerRequest.setName("Maria Silva");
        registerRequest.setEmail("maria@example.com");
        registerRequest.setPassword("Str0ng!Pass");
        registerRequest.setDocument("52998224725");
        registerRequest.setDocumentType("CPF");
        registerRequest.setPhone("+5511999999999");
        registerRequest.setRole("LOJISTA");

        lenient().when(jwtProperties.getAccessTokenExpiration()).thenReturn(900L);
        lenient().when(jwtProperties.getRefreshTokenExpiration()).thenReturn(604800L);
        lenient().when(jwtProperties.getReauthTokenExpiration()).thenReturn(300L);
    }

    private User buildActiveUser() {
        return User.builder()
                .id(UUID.fromString("d0a6d1f0-2ac4-4e1b-b6d4-d3fb8f8d8f11"))
                .name("Maria Silva")
                .email("maria@example.com")
                .passwordHash("$2a$12$hashedpassword")
                .document("52998224725")
                .documentType(DocumentType.CPF)
                .phone("+5511999999999")
                .role(Role.LOJISTA)
                .status(UserStatus.ACTIVE)
                .build();
    }

    private RefreshToken buildStoredRefreshToken(User user, boolean revoked) {
        return RefreshToken.builder()
                .id(UUID.fromString("8f865f3f-d2ef-43ef-afd8-cf4c2a261ad7"))
                .user(user)
                .tokenHash(REFRESH_TOKEN_HASH)
                .expiresAt(OffsetDateTime.now().plusDays(7))
                .revoked(revoked)
                .build();
    }

    @Nested
    @DisplayName("AUTH-001: Register with valid CPF")
    class RegisterValidCpf {

        @Test
        @DisplayName("should register user successfully with valid CPF")
        void shouldRegisterUserSuccessfully() {
            // Arrange
            when(cpfValidator.isValid("52998224725")).thenReturn(true);
            when(userRepository.findByEmail(anyString())).thenReturn(Optional.empty());
            when(userRepository.findByDocument(anyString())).thenReturn(Optional.empty());
            when(passwordEncoder.encode(anyString())).thenReturn("$2a$12$hashedpassword");
            when(jwtService.generateAccessToken(any(User.class))).thenReturn("access.token");
            when(jwtService.generateRefreshToken(any(User.class))).thenReturn("refresh.token");
            when(userRepository.save(any(User.class)))
                    .thenAnswer(
                            invocation -> {
                                User user = invocation.getArgument(0);
                                return User.builder()
                                        .name(user.getName())
                                        .email(user.getEmail())
                                        .passwordHash(user.getPasswordHash())
                                        .document(user.getDocument())
                                        .documentType(user.getDocumentType())
                                        .phone(user.getPhone())
                                        .role(user.getRole())
                                        .status(user.getStatus())
                                        .build();
                            });

            // Act
            AuthResponse response = authService.register(registerRequest);

            // Assert
            assertThat(response.getAccessToken()).isEqualTo("access.token");
            assertThat(response.getRefreshToken()).isEqualTo("refresh.token");
            assertThat(response.getName()).isEqualTo("Maria Silva");
            assertThat(response.getEmail()).isEqualTo("maria@example.com");
            assertThat(response.getRole()).isEqualTo("LOJISTA");
            verify(userRepository)
                    .save(
                            argThat(
                                    user ->
                                            user.getEmail().equals("maria@example.com")
                                                    && user.getRole() == Role.LOJISTA
                                                    && user.getDocumentType() == DocumentType.CPF));
        }
    }

    @Nested
    @DisplayName("AUTH-002: Register with invalid CPF")
    class RegisterInvalidCpf {

        @Test
        @DisplayName("should reject registration with invalid CPF check digits")
        void shouldRejectInvalidCpfCheckDigits() {
            // Arrange
            registerRequest.setDocument("52998224726");
            registerRequest.setDocumentType("CPF");

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CPF")
                    .hasFieldOrPropertyWithValue("httpStatus", 400);

            verify(userRepository, never()).save(any());
        }

        @Test
        @DisplayName("should reject registration with CPF all same digits")
        void shouldRejectCpfAllSameDigits() {
            // Arrange
            registerRequest.setDocument("11111111111");
            registerRequest.setDocumentType("CPF");

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CPF");

            verify(userRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("AUTH-003: Register with valid CNPJ")
    class RegisterValidCnpj {

        @Test
        @DisplayName("should register user successfully with valid CNPJ")
        void shouldRegisterUserWithCnpj() {
            // Arrange
            registerRequest.setDocument("11222333000181");
            registerRequest.setDocumentType("CNPJ");
            when(cnpjValidator.isValid("11222333000181")).thenReturn(true);
            when(userRepository.findByEmail(anyString())).thenReturn(Optional.empty());
            when(userRepository.findByDocument(anyString())).thenReturn(Optional.empty());
            when(passwordEncoder.encode(anyString())).thenReturn("$2a$12$hashedpassword");
            when(jwtService.generateAccessToken(any(User.class))).thenReturn("access.token");
            when(jwtService.generateRefreshToken(any(User.class))).thenReturn("refresh.token");
            when(userRepository.save(any(User.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            // Act
            AuthResponse response = authService.register(registerRequest);

            // Assert
            assertThat(response.getAccessToken()).isEqualTo("access.token");
            verify(userRepository)
                    .save(argThat(user -> user.getDocumentType() == DocumentType.CNPJ));
        }
    }

    @Nested
    @DisplayName("AUTH-004: Register with invalid CNPJ")
    class RegisterInvalidCnpj {

        @Test
        @DisplayName("should reject registration with invalid CNPJ check digits")
        void shouldRejectInvalidCnpjCheckDigits() {
            // Arrange
            registerRequest.setDocument("11222333000171");
            registerRequest.setDocumentType("CNPJ");
            when(cnpjValidator.isValid("11222333000171")).thenReturn(false);

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CNPJ")
                    .hasFieldOrPropertyWithValue("httpStatus", 400);

            verify(userRepository, never()).save(any());
        }

        @Test
        @DisplayName("should reject registration with CNPJ all same digits")
        void shouldRejectCnpjAllSameDigits() {
            // Arrange
            registerRequest.setDocument("11111111111111");
            registerRequest.setDocumentType("CNPJ");
            when(cnpjValidator.isValid("11111111111111")).thenReturn(false);

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CNPJ");

            verify(userRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("AUTH-005: Register with duplicate email")
    class RegisterDuplicateEmail {

        @Test
        @DisplayName("should reject registration with duplicate email")
        void shouldRejectDuplicateEmail() {
            // Arrange
            when(cpfValidator.isValid("52998224725")).thenReturn(true);
            when(userRepository.findByEmail("maria@example.com"))
                    .thenReturn(Optional.of(User.builder().email("maria@example.com").build()));

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "DUPLICATE_EMAIL")
                    .hasFieldOrPropertyWithValue("httpStatus", 409);

            verify(userRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("AUTH-006: Register with duplicate document")
    class RegisterDuplicateDocument {

        @Test
        @DisplayName("should reject registration with duplicate document")
        void shouldRejectDuplicateDocument() {
            // Arrange
            when(cpfValidator.isValid("52998224725")).thenReturn(true);
            when(userRepository.findByEmail(anyString())).thenReturn(Optional.empty());
            when(userRepository.findByDocument("52998224725"))
                    .thenReturn(Optional.of(User.builder().document("52998224725").build()));

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "DUPLICATE_DOCUMENT")
                    .hasFieldOrPropertyWithValue("httpStatus", 409);

            verify(userRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("AUTH-007: Login with valid credentials")
    class LoginValidCredentials {

        @Test
        @DisplayName("should login successfully with valid credentials")
        void shouldLoginSuccessfully() {
            // Arrange
            User user =
                    User.builder()
                            .email("maria@example.com")
                            .passwordHash("$2a$12$hashedpassword")
                            .status(UserStatus.ACTIVE)
                            .role(Role.LOJISTA)
                            .build();
            when(userRepository.findByEmail("maria@example.com")).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("Str0ng!Pass", "$2a$12$hashedpassword")).thenReturn(true);
            when(jwtService.generateAccessToken(user)).thenReturn("access.token");
            when(jwtService.generateRefreshToken(user)).thenReturn("refresh.token");

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            var response = authService.login(loginRequest);

            // Assert
            assertThat(response.getAccessToken()).isEqualTo("access.token");
            assertThat(response.getRefreshToken()).isEqualTo("refresh.token");
            assertThat(response.getExpiresIn()).isEqualTo(900);
        }
    }

    @Nested
    @DisplayName("AUTH-008: Login with invalid password")
    class LoginInvalidPassword {

        @Test
        @DisplayName("should reject login with wrong password")
        void shouldRejectWrongPassword() {
            // Arrange
            User user =
                    User.builder()
                            .email("maria@example.com")
                            .passwordHash("$2a$12$hashedpassword")
                            .status(UserStatus.ACTIVE)
                            .build();
            when(userRepository.findByEmail("maria@example.com")).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("WrongPass1!", "$2a$12$hashedpassword")).thenReturn(false);

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("WrongPass1!");

            // Act
            Throwable thrown = catchThrowable(() -> authService.login(loginRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CREDENTIALS")
                    .hasFieldOrPropertyWithValue("httpStatus", 401);
        }

        @Test
        @DisplayName("should reject login with non-existent email")
        void shouldRejectNonExistentEmail() {
            // Arrange
            when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("unknown@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            Throwable thrown = catchThrowable(() -> authService.login(loginRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CREDENTIALS")
                    .hasFieldOrPropertyWithValue("httpStatus", 401);
        }
    }

    @Nested
    @DisplayName("AUTH-012: Register with weak password")
    class RegisterWeakPassword {

        @Test
        @DisplayName("should reject registration with weak password (no special char)")
        void shouldRejectWeakPassword() {
            // Arrange
            registerRequest.setPassword("12345678");

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown).isInstanceOf(BusinessException.class);

            verify(userRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("AUTH-014: Login with suspended account")
    class LoginSuspendedAccount {

        @Test
        @DisplayName("should reject login with suspended account")
        void shouldRejectSuspendedAccount() {
            // Arrange
            User user =
                    User.builder()
                            .email("suspended@example.com")
                            .passwordHash("$2a$12$hashedpassword")
                            .status(UserStatus.SUSPENDED)
                            .build();
            when(userRepository.findByEmail("suspended@example.com")).thenReturn(Optional.of(user));

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("suspended@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            Throwable thrown = catchThrowable(() -> authService.login(loginRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "ACCOUNT_SUSPENDED")
                    .hasFieldOrPropertyWithValue("httpStatus", 403);
        }

        @Test
        @DisplayName("should reject login with deleted account")
        void shouldRejectDeletedAccount() {
            // Arrange
            User user =
                    User.builder()
                            .email("deleted@example.com")
                            .passwordHash("$2a$12$hashedpassword")
                            .status(UserStatus.DELETED)
                            .build();
            when(userRepository.findByEmail("deleted@example.com")).thenReturn(Optional.of(user));

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("deleted@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            Throwable thrown = catchThrowable(() -> authService.login(loginRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "ACCOUNT_DELETED")
                    .hasFieldOrPropertyWithValue("httpStatus", 403);
        }
    }

    @Nested
    @DisplayName("AUTH-009 and AUTH-010: Refresh token flows")
    class RefreshFlows {

        @Test
        @DisplayName("shouldRefreshTokenSuccessfully")
        void shouldRefreshTokenSuccessfully() {
            // Validates that a valid refresh token rotates and returns a fresh token pair.
            User user = buildActiveUser();
            RefreshToken storedToken = buildStoredRefreshToken(user, false);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));
            when(jwtService.generateAccessToken(user)).thenReturn("new.access.token");
            when(jwtService.generateRefreshToken(user)).thenReturn("new.refresh.token");

            TokenResponse response = authService.refresh(refreshRequest);

            assertThat(response.getAccessToken()).isEqualTo("new.access.token");
            assertThat(response.getRefreshToken()).isEqualTo("new.refresh.token");
            assertThat(response.getExpiresIn()).isEqualTo(900);
        }

        @Test
        @DisplayName("shouldRejectRefreshWithInvalidToken")
        void shouldRejectRefreshWithInvalidToken() {
            // Validates that malformed or unverifiable refresh tokens are rejected.
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("invalid.refresh.token");
            when(jwtService.isTokenValid("invalid.refresh.token")).thenReturn(false);

            Throwable thrown = catchThrowable(() -> authService.refresh(refreshRequest));

            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_REFRESH_TOKEN")
                    .hasFieldOrPropertyWithValue("httpStatus", 401);
        }

        @Test
        @DisplayName("shouldRejectRefreshWithRevokedToken")
        void shouldRejectRefreshWithRevokedToken() {
            // Validates that revoked refresh tokens cannot be reused.
            User user = buildActiveUser();
            RefreshToken storedToken = buildStoredRefreshToken(user, true);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));

            Throwable thrown = catchThrowable(() -> authService.refresh(refreshRequest));

            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "REVOKED_REFRESH_TOKEN")
                    .hasFieldOrPropertyWithValue("httpStatus", 401);
        }

        @Test
        @DisplayName("shouldRotateRefreshTokenOnRefresh")
        void shouldRotateRefreshTokenOnRefresh() {
            // Validates that a successful refresh mints a brand new refresh token.
            User user = buildActiveUser();
            RefreshToken storedToken = buildStoredRefreshToken(user, false);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));
            when(jwtService.generateAccessToken(user)).thenReturn("new.access.token");
            when(jwtService.generateRefreshToken(user)).thenReturn("rotated.refresh.token");

            TokenResponse response = authService.refresh(refreshRequest);

            assertThat(response.getRefreshToken()).isEqualTo("rotated.refresh.token");
            verify(jwtService).generateRefreshToken(user);
        }

        @Test
        @DisplayName("shouldRevokeOldRefreshTokenAfterRotation")
        void shouldRevokeOldRefreshTokenAfterRotation() {
            // Validates that the previously stored refresh token is revoked after rotation.
            User user = buildActiveUser();
            RefreshToken storedToken = buildStoredRefreshToken(user, false);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));
            when(jwtService.generateAccessToken(user)).thenReturn("new.access.token");
            when(jwtService.generateRefreshToken(user)).thenReturn("rotated.refresh.token");

            authService.refresh(refreshRequest);

            verify(refreshTokenRepository, atLeastOnce()).save(any(RefreshToken.class));
        }

        @Test
        @DisplayName("shouldRejectRefreshForDeletedUser")
        void shouldRejectRefreshForDeletedUser() {
            // Validates that refresh is blocked when the token owner has a deleted account.
            User deletedUser = buildActiveUser();
            deletedUser.setStatus(UserStatus.DELETED);
            RefreshToken storedToken = buildStoredRefreshToken(deletedUser, false);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));

            Throwable thrown = catchThrowable(() -> authService.refresh(refreshRequest));

            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "ACCOUNT_DELETED")
                    .hasFieldOrPropertyWithValue("httpStatus", 403);
        }
    }

    @Nested
    @DisplayName("AUTH-013: SHA-256 hash token storage")
    class HashTokenStorage {

        @Test
        @DisplayName("should store SHA-256 hex digest in token_hash, not raw JWT")
        void shouldStoreHashedTokenNotPlaintext() {
            when(cpfValidator.isValid("52998224725")).thenReturn(true);
            when(userRepository.findByEmail(anyString())).thenReturn(Optional.empty());
            when(userRepository.findByDocument(anyString())).thenReturn(Optional.empty());
            when(passwordEncoder.encode(anyString())).thenReturn("$2a$12$hashedpassword");
            when(jwtService.generateAccessToken(any(User.class))).thenReturn("access.token");
            when(jwtService.generateRefreshToken(any(User.class))).thenReturn("refresh.token");
            when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

            authService.register(registerRequest);

            verify(refreshTokenRepository)
                    .save(
                            argThat(
                                    rt ->
                                            rt.getTokenHash().length() == 64
                                                    && rt.getTokenHash().matches("[0-9a-f]+")));
        }

        @Test
        @DisplayName("should hash token before lookup in refresh flow")
        void shouldHashTokenBeforeLookup() {
            User user = buildActiveUser();
            RefreshToken storedToken = buildStoredRefreshToken(user, false);
            RefreshRequest refreshRequest = new RefreshRequest();
            refreshRequest.setRefreshToken("refresh.token");

            when(jwtService.isTokenValid("refresh.token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenHash(REFRESH_TOKEN_HASH))
                    .thenReturn(Optional.of(storedToken));
            when(jwtService.generateAccessToken(user)).thenReturn("new.access.token");
            when(jwtService.generateRefreshToken(user)).thenReturn("new.refresh.token");

            TokenResponse response = authService.refresh(refreshRequest);

            assertThat(response.getAccessToken()).isEqualTo("new.access.token");
            verify(refreshTokenRepository).findByTokenHash(REFRESH_TOKEN_HASH);
        }
    }

    @Nested
    @DisplayName("AUTH-011: Reauthenticate flows")
    class ReauthenticateFlows {

        @Test
        @DisplayName("shouldReauthenticateWithValidPassword")
        void shouldReauthenticateWithValidPassword() {
            // Validates that reauthentication returns a dedicated short-lived token on success.
            User user = buildActiveUser();
            ReauthenticateRequest request = new ReauthenticateRequest();
            request.setPassword("Str0ng!Pass");

            when(userRepository.findById(user.getId())).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("Str0ng!Pass", user.getPasswordHash())).thenReturn(true);
            when(jwtService.generateReauthToken(user)).thenReturn("reauth.token");

            ReauthResponse response = authService.reauthenticate(user.getId().toString(), request);

            assertThat(response.getReauthToken()).isEqualTo("reauth.token");
            assertThat(response.getExpiresIn()).isEqualTo(300);
        }

        @Test
        @DisplayName("shouldRejectReauthenticateWithWrongPassword")
        void shouldRejectReauthenticateWithWrongPassword() {
            // Validates that reauthentication refuses an incorrect password.
            User user = buildActiveUser();
            ReauthenticateRequest request = new ReauthenticateRequest();
            request.setPassword("WrongPass1!");

            when(userRepository.findById(user.getId())).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("WrongPass1!", user.getPasswordHash())).thenReturn(false);

            Throwable thrown =
                    catchThrowable(
                            () -> authService.reauthenticate(user.getId().toString(), request));

            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "INVALID_CREDENTIALS")
                    .hasFieldOrPropertyWithValue("httpStatus", 401);
        }

        @Test
        @DisplayName("shouldRejectReauthenticateForSuspendedUser")
        void shouldRejectReauthenticateForSuspendedUser() {
            // Validates that suspended accounts cannot mint reauthentication tokens.
            User suspendedUser = buildActiveUser();
            suspendedUser.setStatus(UserStatus.SUSPENDED);
            ReauthenticateRequest request = new ReauthenticateRequest();
            request.setPassword("Str0ng!Pass");

            when(userRepository.findById(suspendedUser.getId()))
                    .thenReturn(Optional.of(suspendedUser));

            Throwable thrown =
                    catchThrowable(
                            () ->
                                    authService.reauthenticate(
                                            suspendedUser.getId().toString(), request));

            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "ACCOUNT_SUSPENDED")
                    .hasFieldOrPropertyWithValue("httpStatus", 403);
        }
    }

    @Nested
    @DisplayName("Edge cases for registration")
    class RegistrationEdgeCases {

        @Test
        @DisplayName("should reject registration with null document type")
        void shouldRejectNullDocumentType() {
            // Arrange
            registerRequest.setDocumentType(null);

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "VALIDATION_ERROR")
                    .hasFieldOrPropertyWithValue("httpStatus", 400);

            verify(userRepository, never()).save(any());
        }

        @Test
        @DisplayName("should reject registration with invalid document type")
        void shouldRejectInvalidDocumentType() {
            // Arrange
            registerRequest.setDocumentType("PASSPORT");

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "VALIDATION_ERROR")
                    .hasFieldOrPropertyWithValue("httpStatus", 400);

            verify(userRepository, never()).save(any());
        }

        @Test
        @DisplayName("should check email uniqueness before document uniqueness")
        void shouldCheckEmailBeforeDocument() {
            // Arrange
            when(cpfValidator.isValid("52998224725")).thenReturn(true);
            when(userRepository.findByEmail("maria@example.com"))
                    .thenReturn(Optional.of(User.builder().email("maria@example.com").build()));

            // Act
            Throwable thrown = catchThrowable(() -> authService.register(registerRequest));

            // Assert
            assertThat(thrown)
                    .isInstanceOf(BusinessException.class)
                    .hasFieldOrPropertyWithValue("errorCode", "DUPLICATE_EMAIL");

            verify(userRepository, never()).findByDocument(anyString());
        }
    }
}
