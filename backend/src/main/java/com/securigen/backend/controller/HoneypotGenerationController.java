package com.securigen.backend.controller;

import com.securigen.backend.model.Honeypot;
import com.securigen.backend.repository.HoneypotRepository;
import com.securigen.backend.service.HoneypotGenerationService;
import com.securigen.backend.service.VulnerabilityCatalogService;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/honeypots")
public class HoneypotGenerationController {

    private final HoneypotGenerationService generationService;
    private final HoneypotRepository honeypotRepository;
    private final VulnerabilityCatalogService catalogService;

    public HoneypotGenerationController(
            HoneypotGenerationService generationService,
            HoneypotRepository honeypotRepository,
            VulnerabilityCatalogService catalogService) {
        this.generationService = generationService;
        this.honeypotRepository = honeypotRepository;
        this.catalogService = catalogService;
    }

    @PostMapping("/generate")
    public Map<String, String> generateHoneypot(@RequestBody Map<String, String> request) throws Exception {
        Long id = Long.valueOf(request.get("honeypotId"));
        String type = request.get("type");
        String vulnerabilityId = request.get("vulnerabilityId");

        Honeypot honeypot = honeypotRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Honeypot not found"));
        var vulnerability = catalogService.getById(vulnerabilityId);

        String filePath = generationService.generateHoneypot(type, vulnerabilityId);
        honeypot.setGeneratedFile(filePath);
        honeypot.setVulnerabilityId(vulnerabilityId);
        honeypot.setVulnerabilityName(vulnerability.get("name"));
        honeypotRepository.save(honeypot);

        return Map.of("message", "Honeypot generated successfully", "file", filePath);
    }
}
