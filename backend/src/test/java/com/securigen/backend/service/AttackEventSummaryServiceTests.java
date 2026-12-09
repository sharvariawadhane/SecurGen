package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AttackEventSummaryServiceTests {

    private final AttackLogRepository repository = mock(AttackLogRepository.class);
    private final OllamaService ollamaService = mock(OllamaService.class);
    private final AttackEventSummaryService service =
            new AttackEventSummaryService(repository, ollamaService);

    @Test
    void storesTheLocalModelSummaryOnTheEvent() {
        AttackLog event = new AttackLog();
        event.setId(12L);
        event.setAttackType("PATH_TRAVERSAL");
        event.setPath("/../../etc/passwd");
        event.setRiskScore(60);
        when(repository.findById(12L)).thenReturn(Optional.of(event));
        when(ollamaService.summarize(anyString())).thenReturn("A traversal-style request was recorded.");
        when(repository.save(event)).thenReturn(event);

        AttackLog result = service.summarize(12L);

        assertEquals("A traversal-style request was recorded.", result.getSummary());
        verify(repository).save(event);
    }

    @Test
    void failsClearlyWhenTheModelReturnsNoSummary() {
        when(repository.findById(13L)).thenReturn(Optional.of(new AttackLog()));
        when(ollamaService.summarize(anyString())).thenReturn("  ");

        assertThrows(IllegalStateException.class, () -> service.summarize(13L));
        verify(repository, never()).save(any());
    }
}
