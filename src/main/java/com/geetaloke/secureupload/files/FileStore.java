package com.geetaloke.secureupload.files;

import com.geetaloke.secureupload.security.Audit;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Saves files to disk under a random id. The uploader's file name never becomes part of a path,
 * so "../../etc/passwd" can't escape the storage folder (path traversal).
 * Every lookup takes the owner, so one client can't read another client's file by guessing its id.
 * Metadata is kept in memory to keep the project small; a real service would use a database.
 */
@Component
public class FileStore {

    private final Path root;
    private final Map<String, StoredFile> files = new ConcurrentHashMap<>();

    public FileStore(@Value("${secureupload.storage-dir:uploads}") String storageDir) throws IOException {
        this.root = Path.of(storageDir).toAbsolutePath().normalize();
        Files.createDirectories(root);
    }

    public StoredFile save(String owner, String originalName, FileType type, byte[] content) {
        String id = UUID.randomUUID().toString();
        try {
            Files.write(pathFor(id), content);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        StoredFile file = new StoredFile(id, owner, FileValidator.safeDisplayName(originalName), type,
                content.length, sha256Hex(content), Instant.now());
        files.put(id, file);
        return file;
    }

    /** Empty if the file doesn't exist OR belongs to someone else: the caller can't tell which. */
    public Optional<StoredFile> find(String id, String owner) {
        StoredFile file = files.get(id);
        if (file != null && !file.owner().equals(owner)) {
            Audit.log(owner, "access_other_clients_file", id, "denied");
            return Optional.empty();
        }
        return Optional.ofNullable(file);
    }

    public List<StoredFile> listFor(String owner) {
        return files.values().stream().filter(f -> f.owner().equals(owner)).toList();
    }

    public byte[] read(StoredFile file) {
        try {
            return Files.readAllBytes(pathFor(file.id()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public void delete(StoredFile file) {
        files.remove(file.id());
        try {
            Files.deleteIfExists(pathFor(file.id()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private Path pathFor(String id) {
        // ids are UUIDs we generated, but check anyway: defence in depth
        Path path = root.resolve(UUID.fromString(id).toString()).normalize();
        if (!path.startsWith(root)) {
            throw new IllegalStateException("path escapes storage directory");
        }
        return path;
    }

    private static String sha256Hex(byte[] content) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
