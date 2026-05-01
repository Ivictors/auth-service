package com.empreendedorismo.authservice.integration;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("AUTH Integration Tests — AuthController")
class AuthControllerIntegrationTest {

    private static final String TEST_PRIVATE_KEY_PEM =
            "-----BEGIN PRIVATE KEY-----\n"
                    + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQChszH8FiVBCYRO\n"
                    + "vDrOkclyyVxxcUxoaE+fE4jYTnJPWg+w8edaKD/jE4g8K8IV4gXr9w4hpUyAUnz0\n"
                    + "VsPrPj8sGU0OU317lv1r1JIRCF64YrBntBY6ldKby2wuWqFUW2EQcJrqe0u8c2AF\n"
                    + "umNxn3u1wCF1ahhDtbHbpRaAbEGj6hOOgdmBXN3PgL0FGRJ/2z7v65TfCJyzvIvs\n"
                    + "SNqnhan6TDvDyxoqtkKqzFJZGIk+m5ZwNtUAYB0dqrGm0zvC5iqgrnqn4kNtJnmH\n"
                    + "4njkutxwqV30PhbQxQTWciVDnqviPHADGwaCsMLvuHjELR9hF+hUSTjd5htGCp8u\n"
                    + "HxvtGkaLAgMBAAECggEACM1X4biU45LwjFarvtXpyOFUMmqv9ZkECI1ILDos98vX\n"
                    + "wdKRPPOm8qX8CwZ4xLcuildDAirc3Llgyu40MQiM6Mohyy9ZS9J+zhFeuCWj/laE\n"
                    + "8sg3U44XTlrG80kEsjJdOMdgb3Yxu7ruFbG9OxCq68xfJeSWGI159pJohKof8puz\n"
                    + "rA31DnH6FhH/Lxt+IX67osReWJj0yLqwv/j4FQePvx7aCZSSOG1LXPTqv1kB8SJl\n"
                    + "buKum410kciHkvOEGI7OB9ZWcNca5hWpaTwnSLsfLIJs5BvJCaeNVfpNVXfAxrv8\n"
                    + "Dj401wjXz8mhnNW8AkVie2jNGLYWhBlLgk87Uuu5lQKBgQDZzyOPKwhOPfTHEUB8\n"
                    + "uXlahuTipDEi8IaKcPeeEd3Kswl0F+WreJcdZelBPBo2AT6nwes7xc02XnJPkh+c\n"
                    + "lx2M1paVBcU7ciGLVCHfRiQy6NEF8pCxQnaboIs7n+8lJ0iXMsN+4y+J0yfk7TBD\n"
                    + "0fu8vLmXJwm1WExzuHONTrDg3wKBgQC+DXf43KkgX+thw0nW5aSnjwWu954mFAya\n"
                    + "NXrst40xpQHBSjBKkLeBPvuO0N/zSa5o5ueji5XMgH7usaHJSck4T+W3sdx3hCVw\n"
                    + "BX/DtuK7yKwTXd/56/sr2sIdJJgmt72TjNV18/zf8RU7Je77x0TgFJ3W7DNRWzmE\n"
                    + "AK+Q53Vz1QKBgQCD8OrFi3fYjcd934GFDIXqxNRaRsRNOg8GRjB53LDSXWpYnTFP\n"
                    + "khlYgaevEM1/8XkW/m2VI9mQGd59PTNRFGmeK0/Erl4wCI8xa6GpM0AyZr5YL/xe\n"
                    + "pLhcxgAR+mxPwWBD10h90Pm3L+Z20wftzYIFbv2uBsPmyrplT1MQQp77WQKBgAov\n"
                    + "PpaffJC3ky2SAYr6k3BHQc62hksUF/jLlOLKk05twUJSb3QPfUX30hM9LkMjV61X\n"
                    + "cmJZQJXM7QBtlHXs9lOGNJE7fs0Iz9jI8qfSTSQzBMWk6jPCaZtYBb76Dw1EG2yk\n"
                    + "x2uiv5JgoPqidcQYUaCQekTiM33QnaxtPPtO7ARhAoGACgjl5d3sJm0AWkbdJv+Z\n"
                    + "Hc1c+3dDdBYOzv5/+Qobmr/1+HhmVSyf+bxvAsTnEybxk5T/3dFQhxreJa8+0CrK\n"
                    + "auom5jhuxcaBmPWuJo2tr+eeS6oY4qXrG/YHXE/OUYQnASxJRvoInfth1FPMS9rD\n"
                    + "jB55cqVFYYpRinJ+Cz6uStE=\n"
                    + "-----END PRIVATE KEY-----";

    @Autowired private MockMvc mockMvc;

    @Autowired private ObjectMapper objectMapper;

    @Autowired private UserRepository userRepository;

    @Autowired private PasswordEncoder passwordEncoder;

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
        PrivateKey privateKey = readPrivateKey(TEST_PRIVATE_KEY_PEM);
        Instant now = Instant.now();

        return Jwts.builder()
                .subject(userId)
                .claim("type", "access")
                .claim("role", "LOJISTA")
                .issuedAt(Date.from(now.minusSeconds(901)))
                .expiration(Date.from(now.minusSeconds(1)))
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    private PrivateKey readPrivateKey(String privateKeyPem) throws Exception {
        String sanitizedKey =
                privateKeyPem
                        .replace("-----BEGIN PRIVATE KEY-----", "")
                        .replace("-----END PRIVATE KEY-----", "")
                        .replace("\n", "")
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
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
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
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("11222333000181");
            request.setDocumentType("CNPJ");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
            result.andExpect(status().isCreated()).andExpect(jsonPath("$.role").value("LOJISTA"));
        }

        @Test
        @DisplayName("AUTH-002: should return 400 for invalid CPF check digits")
        void shouldReturn400ForInvalidCpf() throws Exception {
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("52998224726");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CPF"))
                    .andExpect(jsonPath("$.error.message").value(containsString("CPF")));
        }

        @Test
        @DisplayName("AUTH-004: should return 400 for invalid CNPJ check digits")
        void shouldReturn400ForInvalidCnpj() throws Exception {
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setDocument("11222333000171");
            request.setDocumentType("CNPJ");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CNPJ"));
        }

        @Test
        @DisplayName("AUTH-005: should return 409 for duplicate email")
        void shouldReturn409ForDuplicateEmail() throws Exception {
            // Arrange
            RegisterRequest firstRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(firstRequest)))
                    .andExpect(status().isCreated());

            RegisterRequest secondRequest = buildValidRegisterRequest();
            secondRequest.setEmail("maria@example.com");
            secondRequest.setDocument("52998224725");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(secondRequest)));

            // Assert
            result.andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error.code").value("DUPLICATE_EMAIL"));
        }

        @Test
        @DisplayName("AUTH-006: should return 409 for duplicate document")
        void shouldReturn409ForDuplicateDocument() throws Exception {
            // Arrange
            RegisterRequest firstRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(firstRequest)))
                    .andExpect(status().isCreated());

            RegisterRequest secondRequest = buildValidRegisterRequest();
            secondRequest.setEmail("maria2@example.com");
            secondRequest.setDocument("52998224725");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(secondRequest)));

            // Assert
            result.andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error.code").value("DUPLICATE_DOCUMENT"));
        }

        @Test
        @DisplayName("AUTH-012: should return 400 for weak password")
        void shouldReturn400ForWeakPassword() throws Exception {
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setPassword("12345678");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }

        @Test
        @DisplayName("AUTH-013: should return 400 for missing required fields")
        void shouldReturn400ForMissingFields() throws Exception {
            // Arrange
            String emptyBody = "{}";

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                    .andExpect(jsonPath("$.error.details").isArray())
                    .andExpect(jsonPath("$.error.details", hasSize(greaterThanOrEqualTo(1))));
        }

        @Test
        @DisplayName("should return 400 for invalid email format")
        void shouldReturn400ForInvalidEmail() throws Exception {
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setEmail("not-an-email");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }

        @Test
        @DisplayName("should return 400 for invalid role")
        void shouldReturn400ForInvalidRole() throws Exception {
            // Arrange
            RegisterRequest request = buildValidRegisterRequest();
            request.setRole("INVALID_ROLE");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(request)));

            // Assert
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
            // Arrange — registra usuário primeiro
            RegisterRequest registerRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(registerRequest)))
                    .andExpect(status().isCreated());

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            // Assert
            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                    .andExpect(jsonPath("$.expiresIn").value(900));
        }

        @Test
        @DisplayName("AUTH-008: should return 401 for invalid password")
        void shouldReturn401ForInvalidPassword() throws Exception {
            // Arrange — registra usuário primeiro
            RegisterRequest registerRequest = buildValidRegisterRequest();
            mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(registerRequest)))
                    .andExpect(status().isCreated());

            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("maria@example.com");
            loginRequest.setPassword("WrongPass1!");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            // Assert
            result.andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CREDENTIALS"));
        }

        @Test
        @DisplayName("should return 401 for non-existent email")
        void shouldReturn401ForNonExistentEmail() throws Exception {
            // Arrange
            LoginRequest loginRequest = new LoginRequest();
            loginRequest.setEmail("unknown@example.com");
            loginRequest.setPassword("Str0ng!Pass");

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            // Assert
            result.andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("INVALID_CREDENTIALS"));
        }

        @Test
        @DisplayName("AUTH-014: should return 403 for suspended account")
        void shouldReturn403ForSuspendedAccount() throws Exception {
            // Arrange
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

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            // Assert
            result.andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error.code").value("ACCOUNT_SUSPENDED"));
        }

        @Test
        @DisplayName("AUTH-014: should return 403 for deleted account")
        void shouldReturn403ForDeletedAccount() throws Exception {
            // Arrange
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

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/login")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(loginRequest)));

            // Assert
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
            // Arrange — registra e obtém refresh token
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

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            // Assert
            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").isNotEmpty())
                    .andExpect(jsonPath("$.refreshToken").isNotEmpty());
        }

        @Test
        @DisplayName("AUTH-010: should return 401 for revoked refresh token")
        void shouldReturn401ForRevokedRefreshToken() throws Exception {
            // Arrange
            String refreshBody =
                    objectMapper.writeValueAsString(
                            java.util.Map.of("refreshToken", "revoked-or-invalid-token"));

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/refresh")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(refreshBody));

            // Assert
            result.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("shouldReturnNewRefreshTokenOnRefresh")
        void shouldReturnNewRefreshTokenOnRefresh() throws Exception {
            // Validates that refresh rotates the refresh token returned to the client.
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
            // Validates that a rotated refresh token cannot be reused after the first refresh.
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
            // Validates that expired bearer access tokens are rejected at the endpoint boundary.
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
            // Arrange — registra e obtém access token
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

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .header("Authorization", "Bearer " + accessToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            // Assert
            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$.reauthToken").isNotEmpty())
                    .andExpect(jsonPath("$.expiresIn").value(300));
        }

        @Test
        @DisplayName("should return 401 without Authorization header")
        void shouldReturn401WithoutAuthHeader() throws Exception {
            // Arrange
            String reauthBody =
                    objectMapper.writeValueAsString(java.util.Map.of("password", "Str0ng!Pass"));

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            // Assert
            result.andExpect(status().isUnauthorized());
        }

        @Test
        @DisplayName("should return 401 with wrong password on reauthenticate")
        void shouldReturn401WithWrongPassword() throws Exception {
            // Arrange — registra e obtém access token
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

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/reauthenticate")
                                    .header("Authorization", "Bearer " + accessToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(reauthBody));

            // Assert
            result.andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("Error response format")
    class ErrorResponseFormat {

        @Test
        @DisplayName("should return standard error format with requestId")
        void shouldReturnStandardErrorFormat() throws Exception {
            // Arrange
            String emptyBody = "{}";

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").exists())
                    .andExpect(jsonPath("$.error.message").exists())
                    .andExpect(jsonPath("$.error.requestId").exists());
        }

        @Test
        @DisplayName("should return field-level details for validation errors")
        void shouldReturnFieldLevelDetails() throws Exception {
            // Arrange
            String emptyBody = "{}";

            // Act
            ResultActions result =
                    mockMvc.perform(
                            post("/auth/register")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(emptyBody));

            // Assert
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.details").isArray())
                    .andExpect(jsonPath("$.error.details[0].field").exists())
                    .andExpect(jsonPath("$.error.details[0].message").exists());
        }
    }
}
