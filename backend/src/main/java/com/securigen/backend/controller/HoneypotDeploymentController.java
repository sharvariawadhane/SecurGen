package com.securigen.backend.controller;

import com.securigen.backend.model.Honeypot;
import com.securigen.backend.repository.HoneypotRepository;
import com.securigen.backend.service.DockerDeploymentService;
import com.securigen.backend.service.HoneypotGenerationService;
import com.securigen.backend.service.NgrokTunnelService;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.Map;

@RestController
@RequestMapping("/api/honeypots")
public class HoneypotDeploymentController {

    private final DockerDeploymentService dockerDeploymentService;
    private final HoneypotRepository honeypotRepository;
    private final HoneypotGenerationService generationService;
    private final NgrokTunnelService ngrokTunnelService;

    public HoneypotDeploymentController(
            DockerDeploymentService dockerDeploymentService,
            HoneypotRepository honeypotRepository,
            HoneypotGenerationService generationService,
            NgrokTunnelService ngrokTunnelService) {
        this.dockerDeploymentService = dockerDeploymentService;
        this.honeypotRepository = honeypotRepository;
        this.generationService = generationService;
        this.ngrokTunnelService = ngrokTunnelService;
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
            String publicUrl = null;
            try {
                publicUrl = ngrokTunnelService.start(id, result.hostPort());
                honeypot.setPublicUrl(publicUrl);
            } catch (IllegalStateException exception) {
                if (exception.getMessage() != null
                        && exception.getMessage().contains("NGROK_AUTHTOKEN is not configured")) {
                    honeypot.setPublicUrl(null);
                } else {
                    throw exception;
                }
            }
            honeypotRepository.save(honeypot);

            Map<String, String> response = new java.util.LinkedHashMap<>(Map.of(
                    "message", "Deterministic honeypot template deployed successfully",
                    "containerId", result.containerId(),
                    "containerName", result.containerName(),
                    "port", String.valueOf(result.hostPort())
            ));
            if (publicUrl != null) response.put("publicUrl", publicUrl);
            return response;
        } catch (Exception e) {
            honeypot.setStatus("STOPPED");
            honeypotRepository.save(honeypot);
            throw e;
        }
    }

        @PostMapping("/{id}/stop-public")
        public Map<String, String> stopPublicTunnel(@PathVariable Long id) throws Exception {
            Honeypot honeypot = honeypotRepository.findById(id)
                    .orElseThrow(() -> new RuntimeException("Honeypot not found"));
            ngrokTunnelService.stop(id);
            honeypot.setPublicUrl(null);
            honeypotRepository.save(honeypot);
            return Map.of("message", "Public tunnel stopped");
        }
    }

