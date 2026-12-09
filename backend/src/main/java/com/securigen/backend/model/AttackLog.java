package com.securigen.backend.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(
        name = "attack_logs",
        indexes = {
                @Index(name = "idx_attack_timestamp", columnList = "timestamp"),
                @Index(name = "idx_attack_source_time", columnList = "sourceIp,timestamp"),
                @Index(name = "idx_attack_honeypot_time", columnList = "honeypotId,timestamp")
        })
public class AttackLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long honeypotId;

    private String method;

    @Column(length = 2048)
    private String path;

    private String sourceIp;

    @Column(length = 1000)
    private String userAgent;

    private Integer statusCode;

    private LocalDateTime timestamp;

    @Column(length = 4000)
    private String rawLog;

    @Column(length = 64, unique = true)
    private String eventKey;

    private String attackType;

    private String severity;

    private Integer riskScore;

    @Column(length = 128)
    private String sessionId;

    @Column(length = 1200)
    private String recommendation;

    @Column(length = 1200)
    private String summary;

    public AttackLog() {
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getHoneypotId() {
        return honeypotId;
    }

    public void setHoneypotId(Long honeypotId) {
        this.honeypotId = honeypotId;
    }

    public String getMethod() {
        return method;
    }

    public void setMethod(String method) {
        this.method = method;
    }

    public String getPath() {
        return path;
    }

    public void setPath(String path) {
        this.path = path;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public void setUserAgent(String userAgent) {
        this.userAgent = userAgent;
    }

    public Integer getStatusCode() {
        return statusCode;
    }

    public void setStatusCode(Integer statusCode) {
        this.statusCode = statusCode;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    public String getRawLog() {
        return rawLog;
    }

    public void setRawLog(String rawLog) {
        this.rawLog = rawLog;
    }

    public String getEventKey() {
        return eventKey;
    }

    public void setEventKey(String eventKey) {
        this.eventKey = eventKey;
    }

    public String getAttackType() {
        return attackType;
    }

    public void setAttackType(String attackType) {
        this.attackType = attackType;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public Integer getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(Integer riskScore) {
        this.riskScore = riskScore;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public void setRecommendation(String recommendation) {
        this.recommendation = recommendation;
    }

    public String getSummary() {
        return summary;
    }

    public void setSummary(String summary) {
        this.summary = summary;
    }
}