package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class AttackEventIngestionService {

    private final DockerLogService dockerLogService;
    private final DockerEventParserService parserService;
    private final AttackAnalysisService analysisService;
    private final AttackLogRepository attackLogRepository;

    public AttackEventIngestionService(
            DockerLogService dockerLogService,
            DockerEventParserService parserService,
            AttackAnalysisService analysisService,
            AttackLogRepository attackLogRepository) {
        this.dockerLogService = dockerLogService;
        this.parserService = parserService;
        this.analysisService = analysisService;
        this.attackLogRepository = attackLogRepository;
    }

    public void ingestLatest() throws Exception {
        for (var managedHoneypot : dockerLogService.getManagedHoneypots().entrySet()) {
            LocalDateTime latestEventTime = attackLogRepository
                    .findTopByHoneypotIdOrderByTimestampDesc(managedHoneypot.getKey())
                    .map(AttackLog::getTimestamp)
                    .orElse(null);
            List<String> lines = dockerLogService.getHoneypotLogs(
                    managedHoneypot.getValue(), latestEventTime);
            for (String line : lines) {
                parserService.parse(line).ifPresent(this::persistIfNew);
            }
        }
    }

    private void persistIfNew(AttackLog event) {
        if (attackLogRepository.findByEventKey(event.getEventKey()).isPresent()) {
            return;
        }
        analysisService.assess(event);
        if (event.getPath().length() > 2048) {
            event.setPath(event.getPath().substring(0, 2048));
        }
        attackLogRepository.save(event);
    }
}
