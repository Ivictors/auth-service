package com.empreendedorismo.authservice.integration;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.empreendedorismo.authservice.config.JwtProperties;
import com.empreendedorismo.authservice.dto.LoginRequest;
import com.empreendedorismo.authservice.dto.RegisterRequest;
import com.empreendedorismo.authservice.model.User;
import com.empreendedorismo.authservice.model.User.DocumentType;
import com.empreendedorismo.authservice.model.User.Role;
import com.empreendedorismo.authservice.model.User.UserStatus;
import com.empreendedorismo.authservice.repository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
@DisplayName("AUTH Integration Tests \u2014 AuthController")
class AuthControllerIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private JwtProperties jwtProperties;

    @BeforeEach
    void cleanUp() {
        userRepository.deleteAll();
    }

    private RegisterRequest buildValidRegisterRequest() {
        RegisterRequest request = new RegisterRequest();
        request.setName("Maria Silva");
        request.setEmail("maria@example.com");
        request.setPassword("Str0ng!Pass");
        request.setDocument("52998224725");
        request.setDocumentType("CPF");
        request.setPhone("+5511999999999");
        request.setRole("LOJISTA");
        return request;
    }

    private String createExpiredAccessToken(String userId) throws Exception {
        PrivateKey appPrivateKey = parsePrivateKey(jwtProperties.getPrivateKey());
        Instant now = Instant.now();

        return Jwts.builder()
                .subject(userId)
                .claim("type", "access")
                .claim("role", "LOJISTA")
                .issuedAt(Date.from(now.minusSeconds(901)))
                .expiration(Date.from(now.minusSeconds(1)))
                .signWith(appPrivateKey, Jwts.SIG.RS256)
                .compact();
    }

    private PrivateKey parsePrivateKey(String privateKeyPem) throws Exception {
        String sanitizedKey =
                privateKeyPem
                        .replace("-----BEGIN PRIVATE KEY-----", "")
                        .replace("-----END PRIVATE KEY-----", "")
                        .replace("\n", "")
                        .replace("\r", "")
                        .trim();

        byte[] decodedKey = Base64.getDecoder().decode(sanitizedKey);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(decodedKey);
        return KeyFactory.getInstance("RSA").generatePrivate(keySpec);
    }

    @Nested
    @DisplayName("POST /auth/register")
    class RegisterEndpoint {

        @Test
        @DisplayName("AUTH-001: should register with valid CPF and return 201")
        void shouldRegisterWithValidCpf() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isCreated())
                    .andExpect(jsonPath("$.name").value("Maria Silva"))
                    .andExpect(jsonPath("$.email").value("maria@example.com"))
                    .andExpect(jsonPath("$.role").value("LOJISTA"))
                    .andExpect(jsonPath("$.accessToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                    .andExpect(jsonPath("$.expiresIn").value(900));
        }

        @Test
        @DisplayName("AUTH-003: should register with valid CNPJ and return 201")
        void shouldRegisterWithValidCnpj() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("11222333000181");
            request.setDocumentType("CNPJ");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isCreated()).andExpect(jsonPath("$.role").value("LOJISTA"));
        }

        @Test
        @DisplayName("AUTH-002: should return 400 for invalid CPF check digits")
        void shouldReturn400ForInvalidCpf() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("52998224726");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CPF"))
                    .andExpect(jsonPath("$.error.message").value(containsString("CPF")));
        }

        @Test
        @DisplayName("AUTH-004: should return 400 for invalid CNPJ check digits")
        void shouldReturn400ForInvalidCnpj() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("11222333000171");
            request.setDocumentType("CNPJ");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CNPJ"));
        }

        @Test
        @DisplayName("AUTH-005: should return 409 for duplicate email")
        void shouldReturn409ForDuplicateEmail() throws Exception {
            RegisterRequest firstRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(firstRequest)))
                    .andExpect(status().isCreated());

            RegisterRequest secondRequest = buildValidRegisterRequest();
            secondRequest.setEmail("maria@example.com");
            secondRequest.setDocument("52998224725");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(secondRequest)));

            result.andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error.code").value("DUPLICATE_EMAIL"));
        }

        @Test
        @DisplayName("AUTH-006: should return 409 for duplicate document")
        void shouldReturn409ForDuplicateDocument() throws Exception {
            RegisterRequest firstRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(firstRequest)))
                    .andExpect(status().isCreated());

            RegisterRequest secondRequest = buildValidRegisterRequest();
            secondRequest.setEmail("maria2@example.com");
            secondRequest.setDocument("52998224725");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(secondRequest)));

            result.andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error.code").value("DUPLICATE_DOCUMENT"));
        }

        @Test
        @DisplayName("AUTH-012: should return 400 for weak password")
        void shouldReturn400ForWeakPassword() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setPassword("12345678");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }

        @Test
        @DisplayName("AUTH-013: should return 400 for missing required fields")
        void shouldReturn400ForMissingFields() throws Exception {
            String emptyBody = "{}";

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                    .andExpect(jsonPath("$.error.details").isArray())
                    .andExpect(jsonPath("$.error.details", hasSize(greaterThanOrEqualTo(1))));
        }

        @Test
        @DisplayName("should return 400 for invalid email format")
        void shouldReturn400ForInvalidEmail() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setEmail("not-an-email");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }

        @Test
        @DisplayName("should return 400 for invalid role")
        void shouldReturn400ForInvalidRole() throws Exception {
            RegisterRequest request = buildValidRegisterRequest();
            request.setRole("INVALID_ROLE");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }
    }

    @Nested
    @DisplayName("POST /auth/login")
    class LoginEndpoint {

        @Test
        @DisplayName("AUTH-007: should login with valid credentials and return 200")
        void shouldLoginWithValidCredentials() throws Exception {
            RegisterRequest registerRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(registerRequest)))
                    .andExpect(status().isCreated());

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                    .andExpect(jsonPath("$.expiresIn").value(900));
        }

        @Test
        @DisplayName("AUTH-008: should return 401 for invalid password")
        void shouldReturn401ForInvalidPassword() throws Exception {
            RegisterRequest registerRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(registerRequest)))
                    .andExpect(status().isCreated());

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("WrongPass1!");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            result.andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CREDENTIALS"));
        }

        @Test
        @DisplayName("should return 401 for non-existent email")
        void shouldReturn401ForNonExistentEmail() throws Exception {
            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("unknown@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            result.andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CREDENTIALS"));
        }

        @Test
        @DisplayName("AUTH-014: should return 403 for suspended account")
        void shouldReturn403ForSuspendedAccount() throws Exception {
            User suspendedUser =
                    User.builder()
                            .name("Suspended User")
                            .email("suspended@example.com")
                            .passwordHash(passwordEncoder.encode("Str0ng!Pass"))
                            .document("11582738008")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999998")
                            .role(Role.CLIENTE)
                            .status(UserStatus.SUSPENDED)
                            .build();
            userRepository.save(suspendedUser);

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("suspended@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            result.andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error.code").value("ACCOUNT_SUSPENDED"));
        }

        @Test
        @DisplayName("AUTH-014: should return 403 for deleted account")
        void shouldReturn403ForDeletedAccount() throws Exception {
            User deletedUser =
                    User.builder()
                            .name("Deleted User")
                            .email("deleted@example.com")
                            .passwordHash(passwordEncoder.encode("Str0ng!Pass"))
                            .document("11582738008")
                            .documentType(DocumentType.CPF)
                            .phone("+5511999999997")
                            .role(Role.CLIENTE)
                            .status(UserStatus.DELETED)
                            .build();
            userRepository.save(deletedUser);

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("deleted@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            result.andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error.code").value("ACCOUNT_DELETED"));
        }
    }

    @Nested
    @DisplayName("POST /auth/refresh")
    class RefreshEndpoint {

        @Test
        @DisplayName("AUTH-009: should refresh token with valid refresh token")
        void shouldRefreshWithValidToken() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String refreshToken = objectMapper.readTree(responseBody).get("refreshToken").asText();
            String refreshBody =
                    objectMapper.writeValueAsString(java.util.Map.of("refreshToken", refreshToken));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty());
        }

        @Test
        @DisplayName("AUTH-010: should return 401 for revoked refresh token")
        void shouldReturn401ForRevokedRefreshToken() throws Exception {
            String refreshBody =
                    objectMapper.writeValueAsString(
                            java.util.Map.of("refreshToken", "revoked-or-invalid-token"));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            result.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("shouldReturnNewRefreshTokenOnRefresh")
        void shouldReturnNewRefreshTokenOnRefresh() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String previousRefreshToken =
                    objectMapper.readTree(responseBody).get("refreshToken").asText();
            String refreshBody =
                    objectMapper.writeValueAsString(
                            java.util.Map.of("refreshToken", previousRefreshToken));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken", not(equalTo(previousRefreshToken))));
        }

        @Test
        @DisplayName("shouldInvalidateOldRefreshTokenAfterUse")
        void shouldInvalidateOldRefreshTokenAfterUse() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String previousRefreshToken =
                    objectMapper.readTree(responseBody).get("refreshToken").asText();
            String refreshBody =
                    objectMapper.writeValueAsString(
                            java.util.Map.of("refreshToken", previousRefreshToken));

            mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody))
                    .andExpect(status().isOk());

            ResultActions secondAttempt =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            secondAttempt.andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("POST /auth/reauthenticate")
    class ReauthenticateEndpoint {

        @Test
        @DisplayName("shouldReturn401ForExpiredAccessToken")
        void shouldReturn401ForExpiredAccessToken() throws Exception {
            String expiredAccessToken =
                    createExpiredAccessToken("d0a6d1f0-2ac4-4e1b-b6d4-d3fb8f8d8f11");
            String reauthBody =
                    objectMapper.writeValueAsString(java.util.Map.of("password", "Str0ng!Pass"));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .header("Authorization", "Bearer " + expiredAccessToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            result.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("AUTH-011: should reauthenticate with valid password and return reauth token")
        void shouldReauthenticateWithValidPassword() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String accessToken = objectMapper.readTree(responseBody).get("accessToken").asText();
            String reauthBody =
                    objectMapper.writeValueAsString(java.util.Map.of("password", "Str0ng!Pass"));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .header("Authorization", "Bearer " + accessToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.reauthToken").isNotEmpty())
                    .andExpect(jsonPath("$.expiresIn").value(300));
        }

        @Test
        @DisplayName("should return 401 without Authorization header")
        void shouldReturn401WithoutAuthHeader() throws Exception {
            String reauthBody =
                    objectMapper.writeValueAsString(java.util.Map.of("password", "Str0ng!Pass"));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            result.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("should return 401 with wrong password on reauthenticate")
        void shouldReturn401WithWrongPassword() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String accessToken = objectMapper.readTree(responseBody).get("accessToken").asText();
            String reauthBody =
                    objectMapper.writeValueAsString(java.util.Map.of("password", "WrongPass1!"));

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .header("Authorization", "Bearer " + accessToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            result.andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("POST /auth/logout")
    class LogoutEndpoint {

        @Test
        @DisplayName("should logout and return 204")
        void shouldLogoutAndReturn204() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String accessToken = objectMapper.readTree(responseBody).get("accessToken").asText();

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/logout").header("Authorization", "Bearer " + accessToken));

            result.andExpect(status().isNoContent());
        }

        @Test
        @DisplayName("should revoke all refresh tokens after logout")
        void shouldRevokeAllRefreshTokensAfterLogout() throws Exception {
            MvcResult registerResult =
                    mockMvc.perform(
                                    post("/auth/register")
                                            .contentType(MediaType.APPLICATION_JSON)
                                            .content(
                                                    objectMapper.writeValueAsString(
                                                            buildValidRegisterRequest())))
                            .andExpect(status().isCreated())
                            .andReturn();

            String responseBody = registerResult.getResponse().getContentAsString();
            String accessToken = objectMapper.readTree(responseBody).get("accessToken").asText();
            String refreshToken = objectMapper.readTree(responseBody).get("refreshToken").asText();

            mockMvc.perform(post("/auth/logout").header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isNoContent());

            String refreshBody =
                    objectMapper.writeValueAsString(java.util.Map.of("refreshToken", refreshToken));

            ResultActions refreshAfterLogout =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            refreshAfterLogout.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("should return 401 without Authorization header on logout")
        void shouldReturn401WithoutAuthHeaderOnLogout() throws Exception {
            ResultActions result = mockMvc.perform(post("/auth/logout"));

            result.andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("Error response format")
    class ErrorResponseFormat {

        @Test
        @DisplayName("should return standard error format with requestId")
        void shouldReturnStandardErrorFormat() throws Exception {
            String emptyBody = "{}";

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").exists())
                    .andExpect(jsonPath("$.error.message").exists())
                    .andExpect(jsonPath("$.error.requestId").exists());
        }

        @Test
        @DisplayName("should return field-level details for validation errors")
        void shouldReturnFieldLevelDetails() throws Exception {
            String emptyBody = "{}";

            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.details").isArray())
                    .andExpect(jsonPath("$.error.details[0].field").exists())
                    .andExpect(jsonPath("$.error.details[0].message").exists());
        }
    }
}
