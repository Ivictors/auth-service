package com.empreendedorismo.authservice.dto;

public class ReauthResponse {

    private String reauthToken;
    private Integer expiresIn;

    public ReauthResponse() {}

    public String getReauthToken() {
        return reauthToken;
    }

    public void setReauthToken(String reauthToken) {
        this.reauthToken = reauthToken;
    }

    public Integer getExpiresIn() {
        return expiresIn;
    }

    public void setExpiresIn(Integer expiresIn) {
        this.expiresIn = expiresIn;
    }
}
