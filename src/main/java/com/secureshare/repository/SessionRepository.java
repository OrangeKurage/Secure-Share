package com.secureshare.repository;

import com.secureshare.model.Session;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface SessionRepository extends JpaRepository<Session, Integer> {
    Optional<Session> findByJwtToken(String jwtToken);
}