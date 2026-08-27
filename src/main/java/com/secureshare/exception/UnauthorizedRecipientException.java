package com.secureshare.exception;

public class UnauthorizedRecipientException extends RuntimeException {
    public UnauthorizedRecipientException(String message) {
        super(message);
    }
    public UnauthorizedRecipientException(String message, Throwable cause) {
        super(message, cause);
    }
}