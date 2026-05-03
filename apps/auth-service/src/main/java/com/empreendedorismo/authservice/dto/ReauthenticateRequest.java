package com.empreendedorismo.authservice.dto;

import jakarta.validation.constraints.NotBlank;

public class ReauthenticateRequest {

    @NotBlank(message = "Password is required")
    private String password;

    public ReauthenticateRequest() {}

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }
}
