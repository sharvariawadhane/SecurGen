package com.securigen.backend.service;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import com.securigen.backend.model.AttackLog;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Optional;

@Service
public class DockerEventParserService {

    private static final Logger logger = LoggerFactory.getLogger(DockerEventParserService.class);
    private final ObjectMapper objectMapper;

    public DockerEventParserService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public Optional<AttackLog> parse(String rawLine) {
        if (rawLine == null || rawLine.isBlank() || !rawLine.trim().startsWith("{")) {
            return Optional.empty();
        }

        final JsonNode event;
        try {
            event = objectMapper.readTree(rawLine);
        } catch (JacksonException exception) {
            logger.warn("Ignoring malformed structured honeypot log line");
            return Optional.empty();
        }
        if (!"http_request".equals(event.path("event").asText())) {
            return Optional.empty();
        }

        try {
            AttackLog log = new AttackLog();
            log.setHoneypotId(readLong(event, "honeypotId"));
            log.setMethod(requiredText(event, "method"));
            log.setPath(requiredText(event, "path"));
            log.setSourceIp(requiredText(event, "sourceIp"));
            log.setUserAgent(event.path("userAgent").asText(""));
            log.setStatusCode(event.path("statusCode").asInt());
            log.setAttackType(event.path("attackType").isNull() ? null : event.path("attackType").asText(null));
            log.setTimestamp(LocalDateTime.ofInstant(
                    Instant.parse(requiredText(event, "timestamp")), ZoneOffset.UTC));
            log.setEventKey(fingerprint(rawLine));
            log.setRawLog(rawLine.length() > 4000 ? rawLine.substring(0, 4000) : rawLine);
            return Optional.of(log);
        } catch (DateTimeParseException | IllegalArgumentException exception) {
            logger.warn("Ignoring honeypot event with invalid required fields");
            return Optional.empty();
        }
    }

    private String requiredText(JsonNode event, String field) {
        String value = event.path(field).asText();
        if (value.isBlank()) {
            throw new IllegalArgumentException("Missing honeypot event field: " + field);
        }
        return value;
    }

    private Long readLong(JsonNode event, String field) {
        JsonNode value = event.path(field);
        if (value.isMissingNode() || value.isNull() || !value.canConvertToLong()) {
            return null;
        }
        return value.asLong();
    }

    private String fingerprint(String rawLine) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawLine.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("Unable to fingerprint honeypot event", exception);
        }
    }
}
