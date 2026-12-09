package com.securigen.backend.service;

import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

@Service
public class HoneypotGenerationService {

    private final VulnerabilityCatalogService catalogService;

    public HoneypotGenerationService(VulnerabilityCatalogService catalogService) {
        this.catalogService = catalogService;
    }

    public String generateHoneypot(String honeypotType, String vulnerabilityId) throws IOException {
        if (!"WEB".equalsIgnoreCase(honeypotType)) {
            throw new IllegalArgumentException("Only WEB honeypots are supported currently");
        }

        catalogService.getById(vulnerabilityId);
        Path serverFile = Path.of("honeypots", "web", "server.js").toAbsolutePath();
        if (!Files.isRegularFile(serverFile)) {
            throw new IOException("Deterministic WEB honeypot template is missing: " + serverFile);
        }
        return serverFile.toString();
    }
}
