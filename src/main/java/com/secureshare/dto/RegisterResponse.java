package com.secureshare.dto;

public record RegisterResponse(
        Integer userId,
        String email,
        String publicKey,
        String privateKey,
        String warning
) {}
