package com.securigen.backend.controller;

import com.securigen.backend.model.AttackLog;
import com.securigen.backend.repository.AttackLogRepository;
import com.securigen.backend.service.DockerLogParserService;
import com.securigen.backend.service.DockerLogService;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;

@RestController
@RequestMapping("/api/docker")
public class DockerLogController {

    private final DockerLogService dockerLogService;
    private final DockerLogParserService parserService;
    private final AttackLogRepository attackLogRepository;

    public DockerLogController(
            DockerLogService dockerLogService,
            DockerLogParserService parserService,
            AttackLogRepository attackLogRepository) {

        this.dockerLogService = dockerLogService;
        this.parserService = parserService;
        this.attackLogRepository = attackLogRepository;
    }

    @GetMapping("/logs")
    public List<String> getLogs() throws Exception {

        return dockerLogService.getHoneypotLogs(
                "securigen-nginx"
        );
    }

    @GetMapping("/parsed-logs")
    public List<AttackLog> getParsedLogs() throws Exception {

        List<String> rawLogs =
                dockerLogService.getHoneypotLogs(
                        "securigen-nginx"
                );

        List<AttackLog> parsedLogs = new ArrayList<>();

        for (String line : rawLogs) {

            AttackLog attackLog =
                    parserService.parse(line, 1L);

            if (attackLog != null) {
                attackLog.setRawLog(line);
                parsedLogs.add(attackLog);
            }
        }

        return parsedLogs;
    }

    @PostMapping("/import-logs")
    public String importLogs() throws Exception {

        List<String> rawLogs =
                dockerLogService.getHoneypotLogs(
                        "securigen-nginx"
                );

        int imported = 0;
        int skipped = 0;

        for (String line : rawLogs) {

            AttackLog attackLog =
                    parserService.parse(line, 1L);

            if (attackLog == null) {
                continue;
            }

            attackLog.setRawLog(line);

            if (attackLogRepository
                    .findByRawLog(line)
                    .isPresent()) {

                skipped++;
                continue;
            }

            attackLogRepository.save(attackLog);
            imported++;
        }

        return "Import complete. Imported: "
                + imported
                + ", Skipped duplicates: "
                + skipped;
    }
}