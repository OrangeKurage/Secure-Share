package com.secureshare.dto;

import java.time.LocalDateTime;
import java.util.List;

public record FileUploadResponse(
        Integer fileId,
        String fileName,
        String fileType,
        Long fileSize,
        String sha256Hash,
        String signature,
        LocalDateTime uploadDate,
        List<Integer> sharedRecipientIds
) {}