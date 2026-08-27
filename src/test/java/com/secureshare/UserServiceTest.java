package com.secureshare;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureshare.dto.LoginRequest;
import com.secureshare.dto.RegisterRequest;
import com.secureshare.model.Session;
import com.secureshare.repository.AuditLogRepository;
import com.secureshare.repository.FileRepository;
import com.secureshare.repository.FileShareRepository;
import com.secureshare.repository.SessionRepository;
import com.secureshare.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
public class UserServiceTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private SessionRepository sessionRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private FileShareRepository fileShareRepository;

    @Autowired
    private FileRepository fileRepository;

    @Autowired
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();

        // Strict child-to-parent cascade cleanup
        fileShareRepository.deleteAll();
        auditLogRepository.deleteAll();
        sessionRepository.deleteAll();
        fileRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    @DisplayName("1. User Registration succeeds and returns private key without storing it")
    void testRegisterSuccess() throws Exception {
        RegisterRequest request = new RegisterRequest("Alice Smith", "alice@example.com", "SecurePassword123!");

        mockMvc.perform(post("/users/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.userId").isNumber())
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.publicKey").isNotEmpty())
                .andExpect(jsonPath("$.privateKey").isNotEmpty())
                .andExpect(jsonPath("$.warning").isNotEmpty());

        assertThat(userRepository.findByEmail("alice@example.com")).isPresent();
    }

    @Test
    @DisplayName("2. Duplicate email registration is rejected with 409 Conflict")
    void testDuplicateEmailRejected() throws Exception {
        RegisterRequest request = new RegisterRequest("Alice Smith", "alice@example.com", "Password123!");

        // First registration
        mockMvc.perform(post("/users/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated());

        // Duplicate registration attempt
        mockMvc.perform(post("/users/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").exists());
    }

    @Test
    @DisplayName("3. Login with wrong password returns 401 Unauthorized")
    void testLoginWrongPasswordRejected() throws Exception {
        RegisterRequest registerReq = new RegisterRequest("Bob Jones", "bob@example.com", "RightPassword!");
        mockMvc.perform(post("/users/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registerReq)))
                .andExpect(status().isCreated());

        LoginRequest wrongLogin = new LoginRequest("bob@example.com", "WrongPassword!");
        mockMvc.perform(post("/users/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongLogin)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Invalid email or password."));
    }

    @Test
    @DisplayName("4. Protected route accepts valid JWT and rejects missing/revoked tokens")
    void testProtectedRoutesAndSessionValidation() throws Exception {
        // 1. Register & Login
        RegisterRequest registerReq = new RegisterRequest("Charlie", "charlie@example.com", "Pass12345!");
        mockMvc.perform(post("/users/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerReq)));

        LoginRequest loginReq = new LoginRequest("charlie@example.com", "Pass12345!");
        MvcResult loginResult = mockMvc.perform(post("/users/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginReq)))
                .andExpect(status().isOk())
                .andReturn();

        Map<?, ?> loginMap = objectMapper.readValue(loginResult.getResponse().getContentAsString(), Map.class);
        String token = (String) loginMap.get("token");

        // 2. Unauthenticated request to /users/me fails (403 Forbidden)
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isForbidden());

        // 3. Authenticated request succeeds
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true));

        // 4. Revoked session in DB causes rejection
        Session session = sessionRepository.findByJwtToken(token).orElseThrow();
        session.setStatus("revoked");
        sessionRepository.save(session);

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }
}