package com.secureshare.service;

import com.secureshare.crypto.CryptoService;
import com.secureshare.crypto.EncryptedPayload;
import com.secureshare.dto.FileUploadResponse;
import com.secureshare.model.AuditLog;
import com.secureshare.model.FileEntity;
import com.secureshare.model.FileShare;
import com.secureshare.model.User;
import com.secureshare.repository.AuditLogRepository;
import com.secureshare.repository.FileRepository;
import com.secureshare.repository.FileShareRepository;
import com.secureshare.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

@Service
public class FileService {

    private final Path storageDirectory = Paths.get("storage");
    private final FileRepository fileRepository;
    private final FileShareRepository fileShareRepository;
    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final CryptoService cryptoService;

    public FileService(FileRepository fileRepository,
                       FileShareRepository fileShareRepository,
                       UserRepository userRepository,
                       AuditLogRepository auditLogRepository,
                       CryptoService cryptoService) {
        this.fileRepository = fileRepository;
        this.fileShareRepository = fileShareRepository;
        this.userRepository = userRepository;
        this.auditLogRepository = auditLogRepository;
        this.cryptoService = cryptoService;

        try {
            Files.createDirectories(storageDirectory);
        } catch (IOException e) {
            throw new RuntimeException("Could not initialize local storage folder", e);
        }
    }

    @Transactional
    public FileUploadResponse uploadFile(Integer ownerId,
                                         MultipartFile file,
                                         String privateKeyPem,
                                         List<Integer> recipientIds,
                                         String clientIp) throws IOException {

        User owner = userRepository.findById(ownerId)
                .orElseThrow(() -> new IllegalArgumentException("Owner user not found with ID: " + ownerId));

        byte[] plaintext = file.getBytes();

        // 1. Generate fresh AES-256 session key & Encrypt file (AES-GCM)
        SecretKey sessionKey = cryptoService.generateSessionKey();
        EncryptedPayload encryptedPayload = cryptoService.encryptFile(plaintext, sessionKey);

        // Prefix ciphertext with 12-byte IV for storage
        byte[] payloadToStore = ByteBuffer.allocate(12 + encryptedPayload.ciphertext().length)
                .put(encryptedPayload.iv())
                .put(encryptedPayload.ciphertext())
                .array();

        // 2. Hash plaintext (SHA-256)
        byte[] rawHash = cryptoService.hashFile(plaintext);
        String sha256Hex = HexFormat.of().formatHex(rawHash);

        // 3. Sign hash with Owner's Private Key
        PrivateKey senderPrivateKey = decodePrivateKey(privateKeyPem);
        byte[] signatureBytes = cryptoService.signHash(rawHash, senderPrivateKey);
        String signatureBase64 = Base64.getEncoder().encodeToString(signatureBytes);

        // 4. Wrap AES session key with Owner's Public Key
        PublicKey ownerPublicKey = decodePublicKey(owner.getPublicKey());
        byte[] ownerWrappedKey = cryptoService.wrapKey(sessionKey, ownerPublicKey);
        String ownerWrappedKeyBase64 = Base64.getEncoder().encodeToString(ownerWrappedKey);

        // 5. Build and save initial FileEntity
        String originalFilename = file.getOriginalFilename() != null ? file.getOriginalFilename() : "unknown.bin";
        String fileExtension = "";
        int dotIndex = originalFilename.lastIndexOf('.');
        if (dotIndex > 0 && dotIndex < originalFilename.length() - 1) {
            fileExtension = originalFilename.substring(dotIndex + 1);
        }

        FileEntity fileEntity = new FileEntity();
        fileEntity.setOwner(owner);
        fileEntity.setFileName(originalFilename);
        fileEntity.setFileType(fileExtension);
        fileEntity.setFileSize(file.getSize());
        fileEntity.setSha256Hash(sha256Hex);
        fileEntity.setSignature(signatureBase64);
        fileEntity.setEncryptedAESKey(ownerWrappedKeyBase64);
        fileEntity.setStoragePath("pending");

        final FileEntity savedFileEntity = fileRepository.save(fileEntity);

        // 6. Write ciphertext to storage/{FileID}.enc
        Path targetPath = storageDirectory.resolve(savedFileEntity.getFileId() + ".enc");
        Files.write(targetPath, payloadToStore);
        savedFileEntity.setStoragePath(targetPath.toString());
        fileRepository.save(savedFileEntity);

        // 7. Process optional recipient list (using standard loop to avoid lambda capture issues)
        List<Integer> successfulRecipients = new ArrayList<>();
        if (recipientIds != null && !recipientIds.isEmpty()) {
            for (Integer recipientId : recipientIds) {
                Optional<User> recipientOpt = userRepository.findById(recipientId);
                if (recipientOpt.isPresent()) {
                    User recipient = recipientOpt.get();
                    PublicKey recipientPublicKey = decodePublicKey(recipient.getPublicKey());
                    byte[] recipientWrappedKey = cryptoService.wrapKey(sessionKey, recipientPublicKey);

                    FileShare share = new FileShare();
                    share.setFile(savedFileEntity);
                    share.setSender(owner);
                    share.setRecipient(recipient);
                    share.setPermission("download");
                    share.setStatus("active");
                    share.setExpiryDate(LocalDateTime.now().plusDays(7));
                    share.setWrappedKey(Base64.getEncoder().encodeToString(recipientWrappedKey));

                    fileShareRepository.save(share);
                    successfulRecipients.add(recipient.getUserId());
                }
            }
        }

        // 8. Audit Log
        AuditLog log = new AuditLog();
        log.setUser(owner);
        log.setFile(savedFileEntity);
        log.setAction("UPLOAD");
        log.setIpAddress(clientIp);
        log.setStatus("SUCCESS");
        auditLogRepository.save(log);

        return new FileUploadResponse(
                savedFileEntity.getFileId(),
                savedFileEntity.getFileName(),
                savedFileEntity.getFileType(),
                savedFileEntity.getFileSize(),
                savedFileEntity.getSha256Hash(),
                savedFileEntity.getSignature(),
                savedFileEntity.getUploadDate(),
                successfulRecipients
        );
    }

    private PrivateKey decodePrivateKey(String pemBase64) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(pemBase64.replaceAll("\\s+", ""));
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance("RSA").generatePrivate(spec);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid private key format", e);
        }
    }

    private PublicKey decodePublicKey(String pemBase64) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(pemBase64.replaceAll("\\s+", ""));
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid public key format", e);
        }
    }
}