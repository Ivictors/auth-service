package com.empreendedorismo.authservice.controller;

import com.empreendedorismo.authservice.dto.ErrorDetail;
import com.empreendedorismo.authservice.dto.ErrorResponse;
import com.empreendedorismo.authservice.exception.BusinessException;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(BusinessException.class)
    public ResponseEntity<ErrorResponse> handleBusinessException(
            BusinessException ex, HttpServletRequest request) {
        UUID requestId = UUID.randomUUID();
        ErrorResponse errorResponse =
                new ErrorResponse(ex.getErrorCode(), ex.getMessage(), null, requestId);
        return ResponseEntity.status(ex.getHttpStatus()).body(errorResponse);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidationException(
            MethodArgumentNotValidException ex) {
        UUID requestId = UUID.randomUUID();
        List<ErrorDetail> details =
                ex.getBindingResult().getFieldErrors().stream()
                        .map(fe -> new ErrorDetail(fe.getField(), fe.getDefaultMessage()))
                        .collect(Collectors.toList());
        ErrorResponse errorResponse =
                new ErrorResponse("VALIDATION_ERROR", "Invalid request body", details, requestId);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errorResponse);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ErrorResponse> handleAuthenticationException(AuthenticationException ex) {
        UUID requestId = UUID.randomUUID();
        ErrorResponse errorResponse =
                new ErrorResponse("UNAUTHENTICATED", "Authentication is required", null, requestId);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorResponse);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleGenericException(Exception ex) {
        UUID requestId = UUID.randomUUID();
        ErrorResponse errorResponse =
                new ErrorResponse(
                        "INTERNAL_ERROR", "An unexpected error occurred", null, requestId);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
    }
}
