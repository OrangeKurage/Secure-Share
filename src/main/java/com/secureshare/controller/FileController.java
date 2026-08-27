package com.secureshare.controller;

import com.secureshare.dto.FileUploadResponse;
import com.secureshare.service.FileService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/files")
public class FileController {

    private final FileService fileService;

    public FileController(FileService fileService) {
        this.fileService = fileService;
    }

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<FileUploadResponse> uploadFile(
            Authentication authentication,
            @RequestParam("file") MultipartFile file,
            @RequestParam("privateKey") String privateKey,
            @RequestParam(value = "recipientIds", required = false) List<Integer> recipientIds,
            HttpServletRequest request) throws IOException {

        Integer ownerId = (Integer) authentication.getPrincipal();
        String clientIp = request.getRemoteAddr();

        FileUploadResponse response = fileService.uploadFile(ownerId, file, privateKey, recipientIds, clientIp);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}