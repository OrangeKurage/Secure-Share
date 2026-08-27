package com.secureshare;

import com.secureshare.model.FileEntity;
import com.secureshare.model.FileShare;
import com.secureshare.model.User;
import com.secureshare.repository.FileRepository;
import com.secureshare.repository.FileShareRepository;
import com.secureshare.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;

@DataJpaTest
class SchemaRelationshipTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private FileRepository fileRepository;

    @Autowired
    private FileShareRepository fileShareRepository;

    @Test
    @DisplayName("Should persist User, File, and FileShare with valid FK links")
    void testUserFileSharePersistence() {
        // 1. Create Sender & Recipient Users
        User alice = new User("Alice Smith", "alice@example.com", "hash123", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...");
        User bob = new User("Bob Jones", "bob@example.com", "hash456", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEB...");
        alice = userRepository.save(alice);
        bob = userRepository.save(bob);

        assertThat(alice.getUserId()).isNotNull();
        assertThat(bob.getUserId()).isNotNull();

        // 2. Create File owned by Alice
        FileEntity file = new FileEntity();
        file.setOwner(alice);
        file.setFileName("confidential.pdf");
        file.setFileType("pdf");
        file.setStoragePath("/storage/files/confidential.pdf");
        file.setEncryptedAESKey("wrappedKeyOwnerBase64");
        file.setSha256Hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        file.setSignature("rsaSignatureBase64");
        file.setFileSize(2048L);
        file = fileRepository.save(file);

        assertThat(file.getFileId()).isNotNull();
        assertThat(file.getOwner().getEmail()).isEqualTo("alice@example.com");

        // 3. Share File from Alice to Bob
        FileShare share = new FileShare();
        share.setFile(file);
        share.setSender(alice);
        share.setRecipient(bob);
        share.setPermission("download");
        share.setStatus("active");
        share.setExpiryDate(LocalDateTime.now().plusDays(7));
        share.setWrappedKey("recipientWrappedKeyBase64");
        share = fileShareRepository.save(share);

        // 4. Verify Relationships
        assertThat(share.getShareId()).isNotNull();
        assertThat(share.getFile().getFileName()).isEqualTo("confidential.pdf");
        assertThat(share.getSender().getUserId()).isEqualTo(alice.getUserId());
        assertThat(share.getRecipient().getUserId()).isEqualTo(bob.getUserId());
        assertThat(share.getWrappedKey()).isEqualTo("recipientWrappedKeyBase64");
    }
}