package com.empreendedorismo.authservice.dto;

import java.util.List;
import java.util.UUID;

public class ErrorResponse {

    private ErrorBody error;

    public ErrorResponse() {}

    public ErrorResponse(String code, String message, List<ErrorDetail> details, UUID requestId) {
        this.error = new ErrorBody(code, message, details, requestId);
    }

    public ErrorBody getError() {
        return error;
    }

    public void setError(ErrorBody error) {
        this.error = error;
    }

    public static class ErrorBody {
        private String code;
        private String message;
        private List<ErrorDetail> details;
        private UUID requestId;

        public ErrorBody() {}

        public ErrorBody(String code, String message, List<ErrorDetail> details, UUID requestId) {
            this.code = code;
            this.message = message;
            this.details = details;
            this.requestId = requestId;
        }

        public String getCode() {
            return code;
        }

        public void setCode(String code) {
            this.code = code;
        }

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }

        public List<ErrorDetail> getDetails() {
            return details;
        }

        public void setDetails(List<ErrorDetail> details) {
            this.details = details;
        }

        public UUID getRequestId() {
            return requestId;
        }

        public void setRequestId(UUID requestId) {
            this.requestId = requestId;
        }
    }
}
