package com.securigen.backend.service;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;

@Service
public class NgrokTunnelService {

    private static final String NGROK_IMAGE = "securigen-ngrok-agent:local";
    private final ObjectMapper objectMapper;
    private final String authtoken;
    private final HttpClient httpClient = HttpClient.newHttpClient();

    public NgrokTunnelService(
            ObjectMapper objectMapper,
            @Value("${ngrok.authtoken:}") String authtoken) {
        this.objectMapper = objectMapper;
        this.authtoken = authtoken;
    }

    public String start(Long honeypotId, int hostPort) throws Exception {
        if (authtoken.isBlank()) {
            throw new IllegalStateException(
                    "NGROK_AUTHTOKEN is not configured; set it before making a honeypot public");
        }

        Path imageContext = Path.of("..", "ngrok").toAbsolutePath().normalize();
        if (!Files.isRegularFile(imageContext.resolve("Dockerfile"))) {
            throw new IllegalStateException("ngrok Docker build context not found: " + imageContext);
        }
        runCommand("docker", "build", "--tag", NGROK_IMAGE, imageContext.toString());

        String containerName = tunnelName(honeypotId);
        removeExisting(containerName);
        runCommand(
                "docker", "run", "-d",
                "--name", containerName,
                "--env", "NGROK_AUTHTOKEN=" + authtoken,
                "--env", "NGROK_TARGET=host.docker.internal:" + hostPort,
                "--env", "NGROK_WEB_ADDR=0.0.0.0:4040",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true",
                "--pids-limit", "32",
                "--memory", "128m",
                "--cpus", "0.25",
                "--read-only",
                "--tmpfs", "/var/lib/ngrok:rw,noexec,nosuid,size=1m",
                "--label", "com.securigen.project=securigen",
                "--label", "com.securigen.managed=true",
                "--label", "com.securigen.honeypot-id=" + honeypotId,
                "-p", "127.0.0.1:" + inspectorPort(honeypotId) + ":4040",
                NGROK_IMAGE
        );

        URI inspector = URI.create("http://127.0.0.1:" + inspectorPort(honeypotId) + "/api/tunnels");
        for (int attempt = 0; attempt < 20; attempt++) {
            try {
                HttpRequest request = HttpRequest.newBuilder(inspector).GET().build();
                HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() == 200) {
                    JsonNode tunnels = objectMapper.readTree(response.body()).path("tunnels");
                    if (tunnels.isArray() && tunnels.size() > 0) {
                        String url = tunnels.get(0).path("public_url").asText("");
                        if (!url.isBlank()) return url;
                    }
                }
            } catch (java.io.IOException | InterruptedException exception) {
                // The inspector is not ready immediately after the container starts.
                if (exception instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                    throw exception;
                }
            }
            Thread.sleep(500);
        }
        throw new IllegalStateException("ngrok started but did not report a public URL");
    }

    public void stop(Long honeypotId) throws Exception {
        String containerName = tunnelName(honeypotId);
        String id = runCommand("docker", "ps", "-aq", "--filter", "name=^/" + containerName + "$").trim();
        if (!id.isBlank()) runCommand("docker", "rm", "-f", id.lines().findFirst().orElseThrow());
    }

    private void removeExisting(String containerName) throws Exception {
        String id = runCommand("docker", "ps", "-aq", "--filter", "name=^/" + containerName + "$").trim();
        if (!id.isBlank()) runCommand("docker", "rm", "-f", id.lines().findFirst().orElseThrow());
    }

    private String tunnelName(Long honeypotId) {
        return "securigen-ngrok-" + honeypotId;
    }

    private int inspectorPort(Long honeypotId) {
        return 4040 + honeypotId.intValue();
    }

    private String runCommand(String... command) throws Exception {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        List<String> output = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) output.add(line);
        }
        if (process.waitFor() != 0) {
            throw new IllegalStateException("Docker command failed: " + String.join("\n", output));
        }
        return String.join("\n", output);
    }
}
