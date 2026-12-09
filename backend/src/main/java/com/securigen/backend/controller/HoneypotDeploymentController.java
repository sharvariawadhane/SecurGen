package com.securigen.backend.controller;

import com.securigen.backend.model.Honeypot;
import com.securigen.backend.repository.HoneypotRepository;
import com.securigen.backend.service.DockerDeploymentService;
import com.securigen.backend.service.HoneypotGenerationService;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.Map;

@RestController
@RequestMapping("/api/honeypots")
public class HoneypotDeploymentController {

    private final DockerDeploymentService dockerDeploymentService;
    private final HoneypotRepository honeypotRepository;
    private final HoneypotGenerationService generationService;

    public HoneypotDeploymentController(
            DockerDeploymentService dockerDeploymentService,
            HoneypotRepository honeypotRepository,
            HoneypotGenerationService generationService) {
        this.dockerDeploymentService = dockerDeploymentService;
        this.honeypotRepository = honeypotRepository;
        this.generationService = generationService;
    }

    @PostMapping("/{id}/deploy")
    public Map<String, String> deployHoneypot(@PathVariable Long id) throws Exception {
        Honeypot honeypot = honeypotRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Honeypot not found"));

        if (!"WEB".equalsIgnoreCase(honeypot.getType())) {
            throw new RuntimeException("Only WEB honeypots are supported currently");
        }
        if (honeypot.getVulnerabilityId() == null) {
            throw new RuntimeException("Select a vulnerability before deployment");
        }

        honeypot.setStatus("GENERATING");
        honeypotRepository.save(honeypot);

        try {
            String generatedFile = generationService.generateHoneypot(
                    honeypot.getType(), honeypot.getVulnerabilityId());
            honeypot.setGeneratedFile(generatedFile);

            honeypot.setStatus("DEPLOYING");
            honeypotRepository.save(honeypot);

            int hostPort = 8081 + id.intValue() - 1;
            DockerDeploymentService.DeploymentResult result =
                    dockerDeploymentService.deployWebHoneypot(
                            id,
                            java.nio.file.Path.of(generatedFile).getParent().toString(),
                            honeypot.getVulnerabilityId(),
                            hostPort);

            honeypot.setContainerId(result.containerId());
            honeypot.setStatus("RUNNING");
            honeypot.setPort(result.hostPort());
            honeypot.setCreatedAt(honeypot.getCreatedAt() == null ? LocalDateTime.now() : honeypot.getCreatedAt());
            honeypotRepository.save(honeypot);

            return Map.of(
                    "message", "Deterministic honeypot template deployed successfully",
                    "containerId", result.containerId(),
                    "containerName", result.containerName(),
                    "port", String.valueOf(result.hostPort())
            );
        } catch (Exception e) {
            honeypot.setStatus("STOPPED");
            honeypotRepository.save(honeypot);
            throw e;
        }
    }
}
