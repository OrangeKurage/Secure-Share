package com.secureshare.crypto;

import com.secureshare.exception.CryptoSignatureException;
import com.secureshare.exception.IntegrityException;
import com.secureshare.exception.UnauthorizedRecipientException;
import org.springframework.stereotype.Service;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

@Service
public class CryptoService {

    private static final int RSA_KEY_SIZE = 2048;
    private static final int AES_KEY_SIZE = 256;
    private static final int GCM_IV_LENGTH = 12;      // 12 bytes standard for AES-GCM
    private static final int GCM_TAG_LENGTH = 128;     // 128 bits auth tag

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Generates an RSA-2048 key pair.
     */
    public KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_KEY_SIZE, secureRandom);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("RSA KeyPair generation failed", e);
        }
    }

    /**
     * Generates a 256-bit AES symmetric key.
     */
    public SecretKey generateSessionKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(AES_KEY_SIZE, secureRandom);
            return keyGen.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("AES Key generation failed", e);
        }
    }

    /**
     * Encrypts plaintext using AES-256-GCM with a fresh 12-byte IV.
     */
    public EncryptedPayload encryptFile(byte[] plaintext, SecretKey sessionKey) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, sessionKey, spec);

            byte[] ciphertext = cipher.doFinal(plaintext);
            return new EncryptedPayload(ciphertext, iv);
        } catch (GeneralSecurityException e) {
            throw new IntegrityException("Encryption failed", e);
        }
    }

    /**
     * Decrypts AES-256-GCM ciphertext. Throws IntegrityException if tampered.
     */
    public byte[] decryptFile(byte[] ciphertext, byte[] iv, SecretKey sessionKey) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, sessionKey, spec);

            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException e) {
            throw new IntegrityException("Ciphertext integrity compromised (AEAD authentication tag mismatch)", e);
        } catch (GeneralSecurityException e) {
            throw new IntegrityException("Decryption operation failed", e);
        }
    }

    /**
     * Wraps an AES session key with an RSA public key using RSA-OAEP (SHA-256 / MGF1).
     */
    public byte[] wrapKey(SecretKey sessionKey, PublicKey recipientPublicKey) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(Cipher.WRAP_MODE, recipientPublicKey, oaepParams);
            return cipher.wrap(sessionKey);
        } catch (GeneralSecurityException e) {
            throw new UnauthorizedRecipientException("Failed to wrap AES session key for recipient", e);
        }
    }

    /**
     * Unwraps an AES session key using the recipient's RSA private key.
     */
    public SecretKey unwrapKey(byte[] wrappedKey, PrivateKey recipientPrivateKey) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(Cipher.UNWRAP_MODE, recipientPrivateKey, oaepParams);
            Key unwrapped = cipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
            return new SecretKeySpec(unwrapped.getEncoded(), "AES");
        } catch (GeneralSecurityException e) {
            throw new UnauthorizedRecipientException("Failed to unwrap session key. Invalid recipient private key", e);
        }
    }

    /**
     * Computes SHA-256 hash digest of arbitrary byte array.
     */
    public byte[] hashFile(byte[] plaintext) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(plaintext);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 digest algorithm unavailable", e);
        }
    }

    /**
     * Signs a SHA-256 hash using RSA-PSS.
     */
    public byte[] signHash(byte[] fileHash, PrivateKey senderPrivateKey) {
        try {
            Signature signature = Signature.getInstance("RSASSA-PSS");
            PSSParameterSpec pssSpec = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
            signature.setParameter(pssSpec);
            signature.initSign(senderPrivateKey);
            signature.update(fileHash);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new CryptoSignatureException("Failed to generate digital signature", e);
        }
    }

    /**
     * Verifies an RSA-PSS signature against a SHA-256 hash.
     */
    public boolean verifySignature(byte[] signatureBytes, byte[] fileHash, PublicKey senderPublicKey) {
        try {
            Signature signature = Signature.getInstance("RSASSA-PSS");
            PSSParameterSpec pssSpec = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
            signature.setParameter(pssSpec);
            signature.initVerify(senderPublicKey);
            signature.update(fileHash);
            return signature.verify(signatureBytes);
        } catch (GeneralSecurityException e) {
            throw new CryptoSignatureException("Signature verification execution error", e);
        }
    }
}