package com.secureshare.repository;

import com.secureshare.model.FileEntity;
import com.secureshare.model.FileShare;
import com.secureshare.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface FileShareRepository extends JpaRepository<FileShare, Integer> {
    List<FileShare> findByRecipientAndStatus(User recipient, String status);
    List<FileShare> findBySender(User sender);
    Optional<FileShare> findByFileAndRecipient(FileEntity file, User recipient);
}