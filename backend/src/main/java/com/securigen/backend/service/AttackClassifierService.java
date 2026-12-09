package com.securigen.backend.service;

import com.securigen.backend.model.AttackLog;
import org.springframework.stereotype.Service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

@Service
public class AttackClassifierService {

    private static final Pattern JNDI_PATTERN = Pattern.compile("\\$\\{[^}]*jndi\\s*:", Pattern.CASE_INSENSITIVE);
    private static final Pattern TRAVERSAL_PATTERN = Pattern.compile(
            "(?:\\.\\.[/\\\\]|%2e%2e)", Pattern.CASE_INSENSITIVE);
    private static final Pattern SQL_PATTERN = Pattern.compile(
            "\\bunion\\s+(?:all\\s+)?select\\b|\\bselect\\b.+\\bfrom\\b"
                    + "|\\b(?:or|and)\\s+['\"]?[^\\s'\"]+['\"]?\\s*=\\s*['\"]?[^\\s'\"]+",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern SCANNER_PATTERN = Pattern.compile(
            "(?:^|/)(?:\\.env|wp-login\\.php|phpmyadmin|xmlrpc\\.php)(?:/|$|\\?)",
            Pattern.CASE_INSENSITIVE);

    public String classify(AttackLog event) {
        String path = event.getPath() == null ? "" : event.getPath();
        String candidate = path + " " + (event.getUserAgent() == null ? "" : event.getUserAgent());
        try {
            candidate += " " + URLDecoder.decode(path, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            // Malformed percent encoding remains available to the raw pattern checks.
        }

        if (JNDI_PATTERN.matcher(candidate).find()) return "LOG4SHELL_PROBE";
        if (TRAVERSAL_PATTERN.matcher(candidate).find()) return "PATH_TRAVERSAL";
        if (SQL_PATTERN.matcher(candidate).find()) return "SQL_INJECTION";
        if (SCANNER_PATTERN.matcher(candidate).find()) return "WEB_SCANNER";
        String routePath = path.split("\\?", 2)[0];
        if ("POST".equalsIgnoreCase(event.getMethod())
                && routePath.matches("(?i).*/(?:login|admin|api/session)(?:/.*)?")) {
            return "AUTH_ATTEMPT";
        }
        return "UNCLASSIFIED";
    }
}
