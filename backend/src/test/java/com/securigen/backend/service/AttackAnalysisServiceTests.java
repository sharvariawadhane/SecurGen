package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AttackAnalysisServiceTests {

    private final AttackLogRepository repository = mock(AttackLogRepository.class);
    private final AttackAnalysisService service =
            new AttackAnalysisService(repository, new AttackClassifierService());

    @Test
    void scoresSeverityAndRecommendationUsingEventTypeAndRecentActivity() {
        when(repository.countBySourceIpAndTimestampBetween(
                eq("203.0.113.12"), any(LocalDateTime.class), any(LocalDateTime.class))).thenReturn(2L);
        AttackLog event = new AttackLog();
        event.setSourceIp("203.0.113.12");
        event.setHoneypotId(4L);
        event.setMethod("GET");
        event.setPath("/search?q=%24%7Bjndi%3Aldap%3A%2F%2Fprobe%7D");
        event.setTimestamp(LocalDateTime.of(2026, 12, 9, 8, 0));

        service.assess(event);

        assertEquals("LOG4SHELL_PROBE", event.getAttackType());
        assertEquals(80, event.getRiskScore());
        assertEquals("CRITICAL", event.getSeverity());
        assertTrue(event.getRecommendation().contains("do not resolve"));
        assertTrue(event.getSessionId().startsWith("session-"));
    }

    @Test
    void assignsRepeatedEventsFromSameWindowToOneSession() {
        when(repository.countBySourceIpAndTimestampBetween(
                anyString(), any(LocalDateTime.class), any(LocalDateTime.class))).thenReturn(0L);
        AttackLog first = createEvent(LocalDateTime.of(2026, 12, 9, 8, 2));
        AttackLog second = createEvent(LocalDateTime.of(2026, 12, 9, 8, 28));

        service.assess(first);
        service.assess(second);

        assertEquals(first.getSessionId(), second.getSessionId());
    }

    private AttackLog createEvent(LocalDateTime timestamp) {
        AttackLog event = new AttackLog();
        event.setHoneypotId(4L);
        event.setSourceIp("203.0.113.12");
        event.setTimestamp(timestamp);
        event.setMethod("GET");
        event.setPath("/");
        return event;
    }
}
