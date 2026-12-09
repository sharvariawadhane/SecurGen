package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

@SpringBootTest
class AttackEventIngestionIntegrationTests {

    @Autowired
    private AttackLogRepository repository;

    @Test
    void persistsClassifiesScoresAndDeduplicatesContainerEvents() throws Exception {
        String first = """
                {"event":"http_request","timestamp":"2026-12-09T08:00:00Z","honeypotId":5,
                 "method":"GET","path":"/../../etc/passwd","sourceIp":"203.0.113.8",
                 "userAgent":"test","statusCode":404}
                """.replace("\n", "").replace(" ", "");
        String second = """
                {"event":"http_request","timestamp":"2026-12-09T08:01:00Z","honeypotId":5,
                 "method":"GET","path":"/search?q=books","sourceIp":"203.0.113.8",
                 "userAgent":"test","statusCode":200}
                """.replace("\n", "").replace(" ", "");
        String third = """
                {"event":"http_request","timestamp":"2026-12-09T08:02:00Z","honeypotId":5,
                 "method":"GET","path":"/%s/../secret","sourceIp":"203.0.113.8",
                 "userAgent":"test","statusCode":404}
                """.formatted("a".repeat(4500)).replace("\n", "").replace(" ", "");

        DockerLogService dockerLogService = mock(DockerLogService.class);
        when(dockerLogService.getManagedHoneypots()).thenReturn(Map.of(5L, "container-id"));
        when(dockerLogService.getHoneypotLogs(eq("container-id"), isNull()))
                .thenReturn(List.of(first, second, third));
        when(dockerLogService.getHoneypotLogs(eq("container-id"), any()))
                .thenReturn(List.of(first, second, third));
        AttackEventIngestionService ingestion = new AttackEventIngestionService(
                dockerLogService,
                new DockerEventParserService(new ObjectMapper()),
                new AttackAnalysisService(repository, new AttackClassifierService()),
                repository);

        ingestion.ingestLatest();
        ingestion.ingestLatest();

        List<AttackLog> events = repository.findTop200ByOrderByTimestampDesc();
        assertEquals(3, events.size());
        AttackLog traversal = events.stream()
                .filter(event -> "PATH_TRAVERSAL".equals(event.getAttackType())
                        && event.getPath().length() == 2048)
                .findFirst()
                .orElseThrow();
        assertEquals(70, traversal.getRiskScore());
        assertEquals("HIGH", traversal.getSeverity());
        assertEquals(events.get(0).getSessionId(), events.get(1).getSessionId());
    }

    @Test
    void measuresMockedDockerToDatabaseIngestionThroughput() throws Exception {
        List<String> lines = java.util.stream.IntStream.range(0, 100)
                .mapToObj(index -> """
                        {"event":"http_request","timestamp":"%s","honeypotId":1001,
                         "method":"GET","path":"/search?q=item-%d","sourceIp":"198.51.100.55",
                         "userAgent":"benchmark","statusCode":200}
                        """.formatted(Instant.parse("2026-12-09T09:00:00Z").plusSeconds(index), index)
                        .replace("\n", "").replace(" ", ""))
                .toList();
        DockerLogService dockerLogService = mock(DockerLogService.class);
        when(dockerLogService.getManagedHoneypots()).thenReturn(Map.of(1001L, "benchmark-container"));
        when(dockerLogService.getHoneypotLogs(eq("benchmark-container"), isNull())).thenReturn(lines);
        AttackEventIngestionService ingestion = new AttackEventIngestionService(
                dockerLogService,
                new DockerEventParserService(new ObjectMapper()),
                new AttackAnalysisService(repository, new AttackClassifierService()),
                repository);

        long start = System.nanoTime();
        ingestion.ingestLatest();
        long elapsedNanos = Math.max(1, System.nanoTime() - start);
        long persisted = repository.findAll().stream()
                .filter(event -> Long.valueOf(1001L).equals(event.getHoneypotId()))
                .count();

        assertEquals(100, persisted);
        System.out.printf(
                "Mocked Docker-to-H2 ingestion baseline: events=%d, eventsPerSecond=%.0f%n",
                persisted, persisted * 1_000_000_000.0 / elapsedNanos);
    }
}
