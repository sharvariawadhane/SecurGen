package com.securigen.backend.service;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class DockerLogService {

    public List<String> getHoneypotLogs(String containerName) throws Exception {
        return runCommand("docker", "logs", "--tail", "100", containerName);
    }

    public Map<Long, String> getManagedHoneypots() throws Exception {
        List<String> containers = runCommand(
                "docker", "ps", "-a",
                "--filter", "label=com.securigen.project=securigen",
                "--filter", "label=com.securigen.managed=true",
                "--filter", "name=^/securigen-honeypot-[0-9]+$",
                "--format", "{{.ID}}|{{.Names}}");
        Map<Long, String> containerIdsByHoneypotId = new LinkedHashMap<>();
        for (String container : containers) {
            if (!container.isBlank()) {
                String[] parts = container.split("\\|", 2);
                String prefix = "securigen-honeypot-";
                if (parts.length != 2 || parts[0].isBlank() || !parts[1].startsWith(prefix)) {
                    throw new IllegalStateException("Docker returned a managed container with an invalid name");
                }
                Long honeypotId = Long.valueOf(parts[1].substring(prefix.length()));
                if (containerIdsByHoneypotId.putIfAbsent(honeypotId, parts[0]) != null) {
                    throw new IllegalStateException(
                            "Multiple managed containers found for honeypot ID " + honeypotId);
                }
            }
        }
        return containerIdsByHoneypotId;
    }

    public List<String> getHoneypotLogs(String containerId, LocalDateTime latestEventTime) throws Exception {
        if (latestEventTime == null) {
            return runCommand("docker", "logs", "--tail", "1000", containerId);
        }
        String since = latestEventTime.minusSeconds(5).toInstant(ZoneOffset.UTC).toString();
        return runCommand("docker", "logs", "--since", since, containerId);
    }

    private List<String> runCommand(String... command) throws Exception {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        List<String> output = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.add(line);
            }
        }
        int exitCode = process.waitFor();
        if (exitCode != 0) {
            throw new IllegalStateException(
                    "Docker command failed (" + String.join(" ", command) + "): "
                            + String.join("\n", output));
        }
        return output;
    }
}
