package com.example.securitydemo.jwt;

import java.util.List;

public class LoginResponse {
    private String jwtToken;
    private String username;
    private List<String> roles;

    public LoginResponse(String token, List<String> roles,String username) {
        this.jwtToken = token;
        this.username = username;
        this.roles = roles;
    }

    public String getToken() {
        return jwtToken;
    }

    public void setToken(String token) {
        this.jwtToken = token;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public List<String> getRole() {
        return roles;
    }

    public void setRole(List<String> role) {
        this.roles = role;
    }
}
