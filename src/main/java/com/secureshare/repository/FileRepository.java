package com.secureshare.repository;

import com.secureshare.model.FileEntity;
import com.secureshare.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface FileRepository extends JpaRepository<FileEntity, Integer> {
    List<FileEntity> findByOwner(User owner);
}