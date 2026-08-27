package com.secureshare;

import com.secureshare.dto.FileUploadResponse;
import com.secureshare.dto.RegisterRequest;
import com.secureshare.dto.RegisterResponse;
import com.secureshare.model.FileEntity;
import com.secureshare.repository.AuditLogRepository;
import com.secureshare.repository.FileRepository;
import com.secureshare.repository.FileShareRepository;
import com.secureshare.repository.SessionRepository;
import com.secureshare.repository.UserRepository;
import com.secureshare.service.FileService;
import com.secureshare.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
public class FileServiceTest {

    @Autowired
    private FileService fileService;

    @Autowired
    private UserService userService;

    @Autowired
    private FileRepository fileRepository;

    @Autowired
    private FileShareRepository fileShareRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private SessionRepository sessionRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();

        // Strict child-to-parent deletion order
        fileShareRepository.deleteAll();
        auditLogRepository.deleteAll();
        sessionRepository.deleteAll();
        fileRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    @DisplayName("Upload encrypts file, verifies stored bytes differ from plaintext, and populates DB")
    void testFileUploadSuccess() throws Exception {
        RegisterResponse alice = userService.register(new RegisterRequest("Alice", "alice.file@example.com", "Pass123!"));
        RegisterResponse bob = userService.register(new RegisterRequest("Bob", "bob.file@example.com", "Pass123!"));

        byte[] plaintextBytes = "Confidential classified project document data".getBytes(StandardCharsets.UTF_8);
        MockMultipartFile mockFile = new MockMultipartFile(
                "file", "project_specs.pdf", "application/pdf", plaintextBytes
        );

        FileUploadResponse response = fileService.uploadFile(
                alice.userId(),
                mockFile,
                alice.privateKey(),
                List.of(bob.userId()),
                "127.0.0.1"
        );

        // 1. Verify response payload
        assertThat(response.fileId()).isNotNull();
        assertThat(response.fileName()).isEqualTo("project_specs.pdf");
        assertThat(response.fileType()).isEqualTo("pdf");
        assertThat(response.sha256Hash()).hasSize(64);
        assertThat(response.signature()).isNotEmpty();
        assertThat(response.sharedRecipientIds()).containsExactly(bob.userId());

        // 2. Verify File entity persistence
        FileEntity storedEntity = fileRepository.findById(response.fileId()).orElseThrow();
        assertThat(storedEntity.getOwner().getUserId()).isEqualTo(alice.userId());
        assertThat(storedEntity.getEncryptedAESKey()).isNotEmpty();
        assertThat(storedEntity.getStoragePath()).endsWith(".enc");

        // 3. Verify ciphertext stored on disk differs from plaintext
        Path filePath = Paths.get(storedEntity.getStoragePath());
        assertThat(Files.exists(filePath)).isTrue();
        byte[] rawDiskBytes = Files.readAllBytes(filePath);

        assertThat(rawDiskBytes).isNotEqualTo(plaintextBytes);
        assertThat(new String(rawDiskBytes, StandardCharsets.UTF_8)).doesNotContain("Confidential classified");

        // 4. Verify recipient share entry
        assertThat(fileShareRepository.findAll()).hasSize(1);
        assertThat(fileShareRepository.findAll().get(0).getRecipient().getUserId()).isEqualTo(bob.userId());
    }
}