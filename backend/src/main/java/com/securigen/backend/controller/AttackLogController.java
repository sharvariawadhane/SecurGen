package com.securigen.backend.controller;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import com.securigen.backend.service.AttackAnalysisService;
import com.securigen.backend.service.AttackEventIngestionService;
import com.securigen.backend.service.AttackEventSummaryService;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.List;

@RestController
@RequestMapping("/api/attack-logs")
public class AttackLogController {

    private final AttackLogRepository attackLogRepository;
    private final AttackAnalysisService analysisService;
    private final AttackEventIngestionService ingestionService;
    private final AttackEventSummaryService summaryService;

    public AttackLogController(
            AttackLogRepository attackLogRepository,
            AttackAnalysisService analysisService,
            AttackEventIngestionService ingestionService,
            AttackEventSummaryService summaryService) {
        this.attackLogRepository = attackLogRepository;
        this.analysisService = analysisService;
        this.ingestionService = ingestionService;
        this.summaryService = summaryService;
    }

    @PostMapping
    public AttackLog createAttackLog(@RequestBody AttackLog attackLog) {

        if (attackLog.getTimestamp() == null) {
            attackLog.setTimestamp(LocalDateTime.now());
        }
        analysisService.assess(attackLog);
        return attackLogRepository.save(attackLog);
    }

    @GetMapping
    public List<AttackLog> getAllAttackLogs() throws Exception {
        ingestionService.ingestLatest();
        return attackLogRepository.findTop200ByOrderByTimestampDesc();
    }

    @PostMapping("/{id}/summarize")
    public AttackLog summarize(@PathVariable Long id) {
        return summaryService.summarize(id);
    }
}