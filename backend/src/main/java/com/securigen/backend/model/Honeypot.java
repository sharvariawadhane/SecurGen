package com.securigen.backend.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "honeypots")
public class Honeypot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String name;

    private String type;

    private String status;

    private Integer port;

    private String containerId;

    private String vulnerabilityId;

    private String vulnerabilityName;

    private String generatedFile;

    private String publicUrl;

    private LocalDateTime createdAt;

    public Honeypot() {
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public Integer getPort() {
        return port;
    }

    public void setPort(Integer port) {
        this.port = port;
    }

    public String getContainerId() {
        return containerId;
    }

    public void setContainerId(String containerId) {
        this.containerId = containerId;
    }

    public String getVulnerabilityId() { return vulnerabilityId; }

    public void setVulnerabilityId(String vulnerabilityId) { this.vulnerabilityId = vulnerabilityId; }

    public String getVulnerabilityName() { return vulnerabilityName; }

    public void setVulnerabilityName(String vulnerabilityName) { this.vulnerabilityName = vulnerabilityName; }

    public String getGeneratedFile() { return generatedFile; }

    public void setGeneratedFile(String generatedFile) { this.generatedFile = generatedFile; }

    public String getPublicUrl() { return publicUrl; }

    public void setPublicUrl(String publicUrl) { this.publicUrl = publicUrl; }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}