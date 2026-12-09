package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.time.LocalDateTime;

@Service
public class AttackAnalysisService {

    private final AttackLogRepository attackLogRepository;
    private final AttackClassifierService classifierService;

    public AttackAnalysisService(
            AttackLogRepository attackLogRepository,
            AttackClassifierService classifierService) {
        this.attackLogRepository = attackLogRepository;
        this.classifierService = classifierService;
    }

    public void assess(AttackLog event) {
        String type = classifierService.classify(event);
        event.setAttackType(type);

        int baseRisk = switch (type) {
            case "LOG4SHELL_PROBE" -> 70;
            case "PATH_TRAVERSAL" -> 60;
            case "SQL_INJECTION" -> 55;
            case "AUTH_ATTEMPT" -> 30;
            case "WEB_SCANNER" -> 15;
            default -> 5;
        };
        LocalDateTime timestamp = event.getTimestamp() == null ? LocalDateTime.now() : event.getTimestamp();
        long recentEvents = event.getSourceIp() == null
                ? 0
                : attackLogRepository.countBySourceIpAndTimestampBetween(
                        event.getSourceIp(), timestamp.minusMinutes(15), timestamp);
        int score = Math.min(100, baseRisk + (int) Math.min(25, recentEvents * 5));

        event.setRiskScore(score);
        event.setSeverity(score >= 75 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW");
        event.setTimestamp(timestamp);
        event.setSessionId(createSessionId(event, timestamp));
        event.setRecommendation(recommendationFor(type));
    }

    private String recommendationFor(String type) {
        return switch (type) {
            case "LOG4SHELL_PROBE" -> "Preserve the event and review exposed Java logging services; do not resolve or contact probe callback URLs.";
            case "PATH_TRAVERSAL" -> "Review path handling on production services and verify filesystem access is constrained.";
            case "SQL_INJECTION" -> "Review query construction and confirm production database access uses parameterized queries.";
            case "AUTH_ATTEMPT" -> "Review authentication telemetry and verify rate limits and multi-factor controls on real services.";
            case "WEB_SCANNER" -> "Inventory exposed routes and review repeated scanner requests for follow-on activity.";
            default -> "Review this request in context with nearby events from the same source and honeypot.";
        };
    }

    private String createSessionId(AttackLog event, LocalDateTime timestamp) {
        int bucketMinute = timestamp.getMinute() < 30 ? 0 : 30;
        LocalDateTime bucket = timestamp.withMinute(bucketMinute).withSecond(0).withNano(0);
        String identity = String.valueOf(event.getHoneypotId()) + "|"
                + String.valueOf(event.getSourceIp()) + "|" + bucket;
        return "session-" + sha256(identity).substring(0, 24);
    }

    private String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
