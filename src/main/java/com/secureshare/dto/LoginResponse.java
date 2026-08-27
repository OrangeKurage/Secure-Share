package com.secureshare.dto;

public record LoginResponse(String token, String tokenType, long expiresInSeconds) {}
