package com.geetaloke.secureupload.web;

import com.geetaloke.secureupload.files.FileStore;
import com.geetaloke.secureupload.files.FileValidator;
import com.geetaloke.secureupload.files.StoredFile;
import com.geetaloke.secureupload.security.Audit;
import com.geetaloke.secureupload.security.RateLimiter;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/files")
public class FileController {

    private static final Pattern UUID_PATTERN =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    public record FileInfo(String id, String name, String contentType, long size, String sha256, String uploadedAt) {
        static FileInfo of(StoredFile f) {
            return new FileInfo(f.id(), f.name(), f.type().contentType(), f.size(), f.sha256(), f.uploadedAt().toString());
        }
    }

    private final FileValidator validator;
    private final FileStore store;
    private final RateLimiter rateLimiter;

    public FileController(FileValidator validator, FileStore store, RateLimiter rateLimiter) {
        this.validator = validator;
        this.store = store;
        this.rateLimiter = rateLimiter;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<FileInfo> upload(@RequestParam("file") MultipartFile file, Authentication auth)
            throws IOException {
        String client = auth.getName();
        if (!rateLimiter.tryAcquire(client)) {
            Audit.log(client, "upload", null, "rate_limited");
            throw new RateLimitedException();
        }
        byte[] content = file.getBytes();
        var type = validator.validate(file.getOriginalFilename(), content);
        StoredFile stored = store.save(client, file.getOriginalFilename(), type, content);
        Audit.log(client, "upload", stored.id(), "ok");
        return ResponseEntity.status(HttpStatus.CREATED).body(FileInfo.of(stored));
    }

    @GetMapping
    public List<FileInfo> list(Authentication auth) {
        return store.listFor(auth.getName()).stream().map(FileInfo::of).toList();
    }

    @GetMapping("/{id}")
    public ResponseEntity<byte[]> download(@PathVariable String id, Authentication auth) {
        StoredFile file = findOwned(id, auth.getName());
        Audit.log(auth.getName(), "download", id, "ok");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, file.type().contentType())
                // "attachment" makes browsers save the file instead of rendering it in our origin
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(file.name()).build().toString())
                .body(store.read(file));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id, Authentication auth) {
        store.delete(findOwned(id, auth.getName()));
        Audit.log(auth.getName(), "delete", id, "ok");
        return ResponseEntity.noContent().build();
    }

    private StoredFile findOwned(String id, String client) {
        if (!UUID_PATTERN.matcher(id).matches()) {
            throw new NotFoundException();
        }
        return store.find(id, client).orElseThrow(NotFoundException::new);
    }

    public static class NotFoundException extends RuntimeException { }

    public static class RateLimitedException extends RuntimeException { }
}
