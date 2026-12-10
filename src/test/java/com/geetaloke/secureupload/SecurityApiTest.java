package com.geetaloke.secureupload;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The whole API through Spring Security, one test per threat in THREAT_MODEL.md. */
@SpringBootTest
class SecurityApiTest {

    static Path uploadDir;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        uploadDir = Files.createTempDirectory("uploads");
        registry.add("secureupload.storage-dir", uploadDir::toString);
        registry.add("secureupload.rate-limit-per-minute", () -> "10");
        registry.add("secureupload.api-keys",
                () -> "alice:" + sha("alice-key") + ",bob:" + sha("bob-key") + ",carol:" + sha("carol-key"));
    }

    static String sha(String s) {
        return HexFormat.of().formatHex(com.geetaloke.secureupload.security.ApiKeyRegistry.sha256(s));
    }

    @Autowired
    WebApplicationContext context;

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    private static MockMultipartFile pdf(String name) {
        return new MockMultipartFile("file", name, "application/pdf", "%PDF-1.7 test".getBytes(StandardCharsets.US_ASCII));
    }

    private String uploadAs(String key, MockMultipartFile file) throws Exception {
        String body = mvc.perform(multipart("/files").file(file).header("X-API-Key", key))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        Matcher m = Pattern.compile("\"id\":\"([^\"]+)\"").matcher(body);
        assertThat(m.find()).isTrue();
        return m.group(1);
    }

    @Test
    void S1_requestsWithoutAValidKeyAreRejected() throws Exception {
        mvc.perform(get("/files")).andExpect(status().isUnauthorized());
        mvc.perform(get("/files").header("X-API-Key", "guess")).andExpect(status().isUnauthorized());
        mvc.perform(multipart("/files").file(pdf("a.pdf"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/health")).andExpect(status().isOk());
    }

    @Test
    void E1_aClientCannotReadOrDeleteAnotherClientsFile() throws Exception {
        String id = uploadAs("alice-key", pdf("alice.pdf"));

        mvc.perform(get("/files/" + id).header("X-API-Key", "bob-key")).andExpect(status().isNotFound());
        mvc.perform(delete("/files/" + id).header("X-API-Key", "bob-key")).andExpect(status().isNotFound());
        mvc.perform(get("/files").header("X-API-Key", "bob-key")).andExpect(jsonPath("$[?(@.id=='" + id + "')]").isEmpty());

        mvc.perform(get("/files/" + id).header("X-API-Key", "alice-key")).andExpect(status().isOk());
    }

    @Test
    void T1_downloadsAreServedSafely() throws Exception {
        // HTML disguised as text: it must come back as plain text, as an attachment, never rendered
        String id = uploadAs("alice-key", new MockMultipartFile("file", "page.txt", "text/html",
                "<script>alert(1)</script>".getBytes(StandardCharsets.UTF_8)));

        mvc.perform(get("/files/" + id).header("X-API-Key", "alice-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "text/plain; charset=utf-8"))
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"page.txt\""))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"));
    }

    @Test
    void T2_pathTraversalInTheFileNameCannotEscapeStorage() throws Exception {
        String id = uploadAs("alice-key", pdf("../../../../tmp/evil.pdf"));

        mvc.perform(get("/files/" + id).header("X-API-Key", "alice-key"))
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"evil.pdf\""));
        assertThat(uploadDir.resolve(id)).exists();
        assertThat(Path.of("/tmp/evil.pdf")).doesNotExist();
    }

    @Test
    void T3_aProgramRenamedToPdfIsRefused() throws Exception {
        mvc.perform(multipart("/files").header("X-API-Key", "alice-key")
                        .file(new MockMultipartFile("file", "invoice.pdf", "application/pdf", new byte[]{'M', 'Z', 0, 0})))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("file content does not match its .pdf extension"));
    }

    @Test
    void I1_errorsRevealNoInternals() throws Exception {
        String body = mvc.perform(get("/files/not-a-uuid").header("X-API-Key", "alice-key"))
                .andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("Exception", "at com.", uploadDir.toString());
    }

    @Test
    void D2_tooManyUploadsAreThrottled() throws Exception {
        for (int i = 0; i < 10; i++) {
            uploadAs("carol-key", pdf("c" + i + ".pdf"));
        }
        mvc.perform(multipart("/files").file(pdf("c11.pdf")).header("X-API-Key", "carol-key"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "60"));
    }
}
