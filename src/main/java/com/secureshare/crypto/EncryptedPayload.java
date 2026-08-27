package com.secureshare.crypto;

public record EncryptedPayload(byte[] ciphertext, byte[] iv) {}