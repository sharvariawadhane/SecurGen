package com.securigen.backend.repository;

import com.securigen.backend.model.AttackLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.List;

public interface AttackLogRepository extends JpaRepository<AttackLog, Long> {

    Optional<AttackLog> findByRawLog(String rawLog);

    Optional<AttackLog> findByEventKey(String eventKey);

    long countBySourceIpAndTimestampBetween(
            String sourceIp,
            java.time.LocalDateTime from,
            java.time.LocalDateTime to);

    List<AttackLog> findTop200ByOrderByTimestampDesc();

    Optional<AttackLog> findTopByHoneypotIdOrderByTimestampDesc(Long honeypotId);
}