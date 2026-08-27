package com.secureshare;

import com.secureshare.crypto.CryptoService;
import com.secureshare.crypto.EncryptedPayload;
import com.secureshare.exception.IntegrityException;
import com.secureshare.exception.UnauthorizedRecipientException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class   CryptoServiceTest {

    private CryptoService cryptoService;

    @BeforeEach
    void setUp() {
        cryptoService = new CryptoService();
    }

    @Test
    @DisplayName("Test 1: Full Round-Trip (Encrypt, Wrap, Unwrap, Decrypt, Hash, Sign & Verify)")
    void testFullCryptoRoundTrip() {
        byte[] originalContent = "Confidential payload data for secure transfer".getBytes(StandardCharsets.UTF_8);

        // 1. Generate keypairs for Alice (Sender) and Bob (Recipient)
        KeyPair aliceKeyPair = cryptoService.generateKeyPair();
        KeyPair bobKeyPair = cryptoService.generateKeyPair();

        // 2. Generate session key & encrypt content
        SecretKey sessionKey = cryptoService.generateSessionKey();
        EncryptedPayload payload = cryptoService.encryptFile(originalContent, sessionKey);

        // 3. Sender computes digest and signs it
        byte[] hash = cryptoService.hashFile(originalContent);
        byte[] signature = cryptoService.signHash(hash, aliceKeyPair.getPrivate());

        // 4. Wrap session key for Bob
        byte[] wrappedKey = cryptoService.wrapKey(sessionKey, bobKeyPair.getPublic());

        // 5. Bob unwraps key and decrypts content
        SecretKey unwrappedKey = cryptoService.unwrapKey(wrappedKey, bobKeyPair.getPrivate());
        byte[] decryptedContent = cryptoService.decryptFile(payload.ciphertext(), payload.iv(), unwrappedKey);

        // 6. Assertions
        assertThat(decryptedContent).isEqualTo(originalContent);
        assertThat(cryptoService.verifySignature(signature, hash, aliceKeyPair.getPublic())).isTrue();
    }

    @Test
    @DisplayName("Test 2: Unauthorized Recipient Rejection (Wrong Private Key Throws)")
    void testUnauthorizedRecipientRejection() {
        KeyPair bobKeyPair = cryptoService.generateKeyPair();
        KeyPair eveKeyPair = cryptoService.generateKeyPair();
        SecretKey sessionKey = cryptoService.generateSessionKey();

        // Wrap key strictly for Bob
        byte[] wrappedKeyForBob = cryptoService.wrapKey(sessionKey, bobKeyPair.getPublic());

        // Eve attempts to unwrap using her own private key -> must throw UnauthorizedRecipientException
        assertThatThrownBy(() -> cryptoService.unwrapKey(wrappedKeyForBob, eveKeyPair.getPrivate()))
                .isInstanceOf(UnauthorizedRecipientException.class);
    }

    @Test
    @DisplayName("Test 3: Tamper Detection (Flipped Ciphertext Byte Throws IntegrityException)")
    void testTamperDetection() {
        byte[] originalContent = "Tamper proof integrity check".getBytes(StandardCharsets.UTF_8);
        SecretKey sessionKey = cryptoService.generateSessionKey();
        EncryptedPayload payload = cryptoService.encryptFile(originalContent, sessionKey);

        // Intentionally flip the first byte of ciphertext
        byte[] tamperedCiphertext = payload.ciphertext().clone();
        tamperedCiphertext[0] ^= 0xFF;

        // Decrypting tampered payload must fail GCM tag validation and throw IntegrityException
        assertThatThrownBy(() -> cryptoService.decryptFile(tamperedCiphertext, payload.iv(), sessionKey))
                .isInstanceOf(IntegrityException.class)
                .hasMessageContaining("Ciphertext integrity compromised");
    }
}