package com.geetaloke.secureupload.web;

import com.geetaloke.secureupload.files.RejectedFileException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

import java.util.Map;

/**
 * Turns errors into short JSON messages (threat model: Information disclosure).
 * Clients never see stack traces, class names or file paths; unexpected errors are logged
 * on the server with a reference the client can quote.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(RejectedFileException.class)
    ResponseEntity<Map<String, String>> rejected(RejectedFileException e) {
        return error(HttpStatus.BAD_REQUEST, e.getMessage());
    }

    @ExceptionHandler({MissingServletRequestPartException.class, MissingServletRequestParameterException.class})
    ResponseEntity<Map<String, String>> missingFile() {
        return error(HttpStatus.BAD_REQUEST, "send the file as multipart form field 'file'");
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    ResponseEntity<Map<String, String>> tooLarge() {
        return error(HttpStatus.CONTENT_TOO_LARGE, "file is too large");
    }

    @ExceptionHandler(FileController.NotFoundException.class)
    ResponseEntity<Map<String, String>> notFound() {
        return error(HttpStatus.NOT_FOUND, "file not found");
    }

    @ExceptionHandler(FileController.RateLimitedException.class)
    ResponseEntity<Map<String, String>> rateLimited() {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).header("Retry-After", "60")
                .body(Map.of("error", "too many uploads; try again in a minute"));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> unexpected(Exception e) {
        String reference = java.util.UUID.randomUUID().toString().substring(0, 8);
        LOG.error("unexpected error, reference {}", reference, e);
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal error, reference " + reference);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", message));
    }
}
