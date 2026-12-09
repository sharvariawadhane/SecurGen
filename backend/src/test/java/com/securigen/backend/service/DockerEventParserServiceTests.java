package com.securigen.backend.service;

import tools.jackson.databind.ObjectMapper;
import com.securigen.backend.model.AttackLog;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DockerEventParserServiceTests {

    private final DockerEventParserService parser = new DockerEventParserService(new ObjectMapper());

    @Test
    void parsesStructuredRequestEvents() {
        String raw = """
                {"event":"http_request","timestamp":"2026-12-09T08:00:00Z","honeypotId":7,
                 "method":"GET","path":"/search?q=test","sourceIp":"203.0.113.12",
                 "userAgent":"scanner","attackType":"WEB_SCANNER","statusCode":404}
                """.replace("\n", "").replace(" ", "");

        AttackLog event = parser.parse(raw).orElseThrow();

        assertEquals(7L, event.getHoneypotId());
        assertEquals("WEB_SCANNER", event.getAttackType());
        assertEquals("203.0.113.12", event.getSourceIp());
        assertEquals(404, event.getStatusCode());
        assertNotNull(event.getTimestamp());
    }

    @Test
    void ignoresNonEventDockerOutput() {
        assertTrue(parser.parse("honeypot listening on 8080").isEmpty());
        assertTrue(parser.parse("{\"event\":\"server_started\"}").isEmpty());
    }
}
