package com.securigen.backend.service;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

@Service
public class DockerDeploymentService {

    public DeploymentResult deployWebHoneypot(
            Long honeypotId,
            String templateDirectory,
            String profileId,
            int hostPort) throws Exception {
        String imageName = "securigen-honeypot:" + honeypotId;
        String containerName = "securigen-honeypot-" + honeypotId;

        runCommand("docker", "build", "-t", imageName, templateDirectory);
        removeExistingProjectContainer(containerName);

        String containerId = runCommand(
                "docker", "run", "-d",
                "--name", containerName,
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true",
                "--pids-limit", "128",
                "--memory", "128m",
                "--cpus", "0.5",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "--log-opt", "max-size=10m",
                "--log-opt", "max-file=3",
                "--label", "com.securigen.project=securigen",
                "--label", "com.securigen.managed=true",
                "--label", "com.securigen.honeypot-id=" + honeypotId,
                "--env", "HONEYPOT_ID=" + honeypotId,
                "--env", "HONEYPOT_PROFILE=" + profileId,
                "--env", "HONEYPOT_TRUST_PROXY=1",
                "-p", "127.0.0.1:" + hostPort + ":8080",
                imageName
        ).trim();

        return new DeploymentResult(containerId, containerName, hostPort);
    }

    private void removeExistingProjectContainer(String containerName) throws Exception {
        String matchingContainers = runCommand(
                "docker", "ps", "-aq", "--filter", "name=^/" + containerName + "$");
        if (matchingContainers.isBlank()) {
            return;
        }
        String containerId = matchingContainers.lines().findFirst().orElseThrow().trim();
        String labels = runCommand("docker", "inspect", "--format", "{{.Config.Labels}}", containerId);
        if (!labels.contains("com.securigen.project:securigen")
                || !labels.contains("com.securigen.managed:true")) {
            throw new IllegalStateException(
                    "Refusing to replace a container that is not managed by SecuriGen: " + containerName);
        }
        runCommand("docker", "rm", "-f", containerId);
    }

    private String runCommand(String... command) throws Exception {
        ProcessBuilder processBuilder = new ProcessBuilder(command);
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
        List<String> output = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) output.add(line);
        }
        int exitCode = process.waitFor();
        if (exitCode != 0) throw new RuntimeException("Docker command failed: " + String.join("\n", output));
        return String.join("\n", output);
    }

    public record DeploymentResult(String containerId, String containerName, int hostPort) {}
}
