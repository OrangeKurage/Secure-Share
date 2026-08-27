package com.secureshare.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "File_share")
public class FileShare {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "ShareID")
    private Integer shareId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "FileID", nullable = false)
    private FileEntity file;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "SenderID", nullable = false)
    private User sender;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "RecipientID", nullable = false)
    private User recipient;

    @Column(name = "Permission", length = 20, nullable = false)
    private String permission; // 'view' or 'download'

    @Column(name = "ExpiryDate")
    private LocalDateTime expiryDate;

    @Column(name = "ShareDate", updatable = false)
    private LocalDateTime shareDate = LocalDateTime.now();

    @Column(name = "Status", length = 20)
    private String status = "active"; // 'active', 'revoked', 'expired'

    @Lob
    @Column(name = "WrappedKey", columnDefinition = "TEXT", nullable = false)
    private String wrappedKey;

    public FileShare() {}

    public Integer getShareId() { return shareId; }
    public void setShareId(Integer shareId) { this.shareId = shareId; }

    public FileEntity getFile() { return file; }
    public void setFile(FileEntity file) { this.file = file; }

    public User getSender() { return sender; }
    public void setSender(User sender) { this.sender = sender; }

    public User getRecipient() { return recipient; }
    public void setRecipient(User recipient) { this.recipient = recipient; }

    public String getPermission() { return permission; }
    public void setPermission(String permission) { this.permission = permission; }

    public LocalDateTime getExpiryDate() { return expiryDate; }
    public void setExpiryDate(LocalDateTime expiryDate) { this.expiryDate = expiryDate; }

    public LocalDateTime getShareDate() { return shareDate; }
    public void setShareDate(LocalDateTime shareDate) { this.shareDate = shareDate; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getWrappedKey() { return wrappedKey; }
    public void setWrappedKey(String wrappedKey) { this.wrappedKey = wrappedKey; }
}