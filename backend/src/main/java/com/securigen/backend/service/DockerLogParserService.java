package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class DockerLogParserService {

    private static final Pattern LOG_PATTERN = Pattern.compile(
            "^(\\S+) - (\\S+) (\\S+) HTTP/\\S+ (\\d+) \"(.*)\"$"
    );

    public AttackLog parse(String logLine, Long honeypotId) {

        Matcher matcher = LOG_PATTERN.matcher(logLine);

        if (!matcher.matches()) {
            return null;
        }

        String sourceIp = matcher.group(1);
        String method = matcher.group(2);
        String path = matcher.group(3);
        int statusCode = Integer.parseInt(matcher.group(4));
        String userAgent = matcher.group(5);

        AttackLog attackLog = new AttackLog();

        attackLog.setHoneypotId(honeypotId);
        attackLog.setSourceIp(cleanIp(sourceIp));
        attackLog.setMethod(method);
        attackLog.setPath(path);
        attackLog.setStatusCode(statusCode);
        attackLog.setUserAgent(userAgent);
        attackLog.setTimestamp(LocalDateTime.now());

        return attackLog;
    }

    private String cleanIp(String ip) {

        if (ip.startsWith("::ffff:")) {
            return ip.substring(7);
        }

        return ip;
    }
}