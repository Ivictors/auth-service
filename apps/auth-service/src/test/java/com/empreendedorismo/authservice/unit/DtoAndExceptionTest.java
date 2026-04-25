package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.dto.ErrorDetail;
import com.empreendedorismo.authservice.dto.ErrorResponse;
import com.empreendedorismo.authservice.exception.BusinessException;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayName("BusinessException Tests")
class BusinessExceptionTest {

    @Nested
    @DisplayName("Exception construction")
    class ExceptionConstruction {

        @Test
        @DisplayName("should create exception with all fields")
        void shouldCreateExceptionWithAllFields() {

            String errorCode = "INVALID_CPF";
            String message = "Invalid CPF check digits";
            int httpStatus = 400;

            BusinessException ex = new BusinessException(errorCode, message, httpStatus);

            assertThat(ex.getErrorCode()).isEqualTo("INVALID_CPF");
            assertThat(ex.getMessage()).isEqualTo("Invalid CPF check digits");
            assertThat(ex.getHttpStatus()).isEqualTo(400);
        }

        @Test
        @DisplayName("should be instance of RuntimeException")
        void shouldBeRuntimeException() {

            BusinessException ex = new BusinessException("TEST", "test", 500);

            Class<? extends BusinessException> exClass = ex.getClass();

            assertThat(exClass).isAssignableTo(RuntimeException.class);
        }
    }
}

@DisplayName("ErrorResponse Tests")
class ErrorResponseTest {

    @Nested
    @DisplayName("ErrorResponse construction")
    class ErrorResponseConstruction {

        @Test
        @DisplayName("should create error response with details")
        void shouldCreateWithDetails() {

            UUID requestId = UUID.randomUUID();
            List<ErrorDetail> details =
                    List.of(
                            new ErrorDetail("email", "must be a valid email address"),
                            new ErrorDetail("price", "must be greater than 0"));

            ErrorResponse response =
                    new ErrorResponse(
                            "VALIDATION_ERROR", "Invalid request body", details, requestId);

            assertThat(response.getError().getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(response.getError().getMessage()).isEqualTo("Invalid request body");
            assertThat(response.getError().getDetails()).hasSize(2);
            assertThat(response.getError().getRequestId()).isEqualTo(requestId);
        }

        @Test
        @DisplayName("should create error response without details")
        void shouldCreateWithoutDetails() {
            UUID requestId = UUID.randomUUID();

            ErrorResponse response =
                    new ErrorResponse(
                            "DUPLICATE_EMAIL", "Email already registered", null, requestId);

            assertThat(response.getError().getCode()).isEqualTo("DUPLICATE_EMAIL");
            assertThat(response.getError().getDetails()).isNull();
        }
    }
}
