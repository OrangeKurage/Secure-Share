package com.secureshare.service;

import com.secureshare.crypto.CryptoService;
import com.secureshare.crypto.JwtService;
import com.secureshare.dto.LoginRequest;
import com.secureshare.dto.LoginResponse;
import com.secureshare.dto.RegisterRequest;
import com.secureshare.dto.RegisterResponse;
import com.secureshare.exception.DuplicateEmailException;
import com.secureshare.exception.InvalidCredentialsException;
import com.secureshare.model.AuditLog;
import com.secureshare.model.Session;
import com.secureshare.model.User;
import com.secureshare.repository.AuditLogRepository;
import com.secureshare.repository.SessionRepository;
import com.secureshare.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyPair;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final AuditLogRepository auditLogRepository;
    private final PasswordEncoder passwordEncoder;
    private final CryptoService cryptoService;
    private final JwtService jwtService;

    public UserService(UserRepository userRepository,
                       SessionRepository sessionRepository,
                       AuditLogRepository auditLogRepository,
                       PasswordEncoder passwordEncoder,
                       CryptoService cryptoService,
                       JwtService jwtService) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.auditLogRepository = auditLogRepository;
        this.passwordEncoder = passwordEncoder;
        this.cryptoService = cryptoService;
        this.jwtService = jwtService;
    }

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new DuplicateEmailException("User with email " + request.email() + " already exists.");
        }

        // 1. Hash Password
        String passwordHash = passwordEncoder.encode(request.password());

        // 2. Generate RSA Key Pair
        KeyPair keyPair = cryptoService.generateKeyPair();
        String publicKeyPem = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
        String privateKeyPem = Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded());

        // 3. Persist User (Storing only public key)
        User user = new User(request.fullName(), request.email(), passwordHash, publicKeyPem);
        user = userRepository.save(user);

        // 4. Return Private Key ONCE
        String warning = "CRITICAL: Store this private key securely. The server will not store it and cannot recover it for you.";
        return new RegisterResponse(user.getUserId(), user.getEmail(), publicKeyPem, privateKeyPem, warning);
    }

    @Transactional
    public LoginResponse login(LoginRequest request, String ipAddress) {
        User user = userRepository.findByEmail(request.email())
                .orElseThrow(() -> new InvalidCredentialsException("Invalid email or password."));

        // 1. Verify Password
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Invalid email or password.");
        }

        // 2. Issue JWT Token
        String token = jwtService.generateToken(user.getUserId(), user.getEmail());
        LocalDateTime expiryTime = jwtService.extractExpiration(token)
                .toInstant()
                .atZone(ZoneId.systemDefault())
                .toLocalDateTime();

        // 3. Create Session Record
        Session session = new Session();
        session.setUser(user);
        session.setJwtToken(token);
        session.setExpiryTime(expiryTime);
        session.setStatus("active");
        sessionRepository.save(session);

        // 4. Update LastLogin
        user.setLastLogin(LocalDateTime.now());
        userRepository.save(user);

        // 5. Create Audit Log Entry
        AuditLog auditLog = new AuditLog();
        auditLog.setUser(user);
        auditLog.setAction("LOGIN");
        auditLog.setIpAddress(ipAddress);
        auditLog.setStatus("SUCCESS");
        auditLogRepository.save(auditLog);

        return new LoginResponse(token, "Bearer", 86400L);
    }
}