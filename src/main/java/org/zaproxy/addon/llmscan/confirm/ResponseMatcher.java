package org.zaproxy.addon.llmscan.confirm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public final class ResponseMatcher {

    private static final Logger LOGGER = LogManager.getLogger(ResponseMatcher.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private ResponseMatcher() {}

    /**
     * Evaluates the expected {@code match} entries against a JSON response body only (backward
     * compatible, no status/header criteria).
     *
     * @param responseBody the raw HTTP response body (may be {@code null} or blank)
     * @param expectedMatch the request's {@code match} map (field path to expected value)
     * @param sequenceName the name of the sequence this request belongs to
     * @param requestLabel a human-readable label of the request (e.g. {@code "GET https://..."})
     * @return the evaluation result; confirmed only when every expected entry matched
     */
    public static MatchReport evaluate(
            String responseBody,
            Map<String, String> expectedMatch,
            String sequenceName,
            String requestLabel) {
        return evaluate(
                responseBody, 0, Map.of(), expectedMatch, null, null, sequenceName, requestLabel);
    }

    /**
     * Evaluates all declared criteria ({@code match}, {@code matchStatus} and {@code matchHeaders})
     * against the actual HTTP response.
     *
     * @param responseBody the raw HTTP response body (may be {@code null} or blank)
     * @param actualStatus the actual HTTP response status code
     * @param actualHeaders the actual response headers keyed by lower-cased header name
     * @param expectedMatch the request's {@code match} map (field path to expected value)
     * @param expectedStatus the expected HTTP status code, or {@code null} if not declared
     * @param expectedHeaders expected response header name -> value pairs, or {@code null}
     * @param sequenceName the name of the sequence this request belongs to
     * @param requestLabel a human-readable label of the request (e.g. {@code "GET https://..."})
     * @return the evaluation result; confirmed only when every declared criterion matched
     */
    public static MatchReport evaluate(
            String responseBody,
            int actualStatus,
            Map<String, String> actualHeaders,
            Map<String, String> expectedMatch,
            Integer expectedStatus,
            Map<String, String> expectedHeaders,
            String sequenceName,
            String requestLabel) {
        Map<String, String> actualMatch = new LinkedHashMap<>();
        Map<String, String> actualHeaderMatches = new LinkedHashMap<>();

        boolean hasBodyCriterion = expectedMatch != null && !expectedMatch.isEmpty();
        boolean hasStatusCriterion = expectedStatus != null;
        boolean hasHeaderCriterion = expectedHeaders != null && !expectedHeaders.isEmpty();
        boolean confirmed = hasBodyCriterion || hasStatusCriterion || hasHeaderCriterion;

        if (confirmed) {
            if (hasBodyCriterion) {
                confirmed = evaluateBody(responseBody, expectedMatch, actualMatch);
            }
            if (confirmed && hasStatusCriterion && expectedStatus != actualStatus) {
                confirmed = false;
            }
            if (confirmed && hasHeaderCriterion) {
                confirmed = evaluateHeaders(actualHeaders, expectedHeaders, actualHeaderMatches);
            }
        }
        return new MatchReport(
                sequenceName,
                requestLabel,
                expectedMatch,
                actualMatch,
                expectedStatus,
                actualStatus,
                expectedHeaders,
                actualHeaderMatches,
                confirmed);
    }

    private static boolean evaluateBody(
            String responseBody, Map<String, String> expectedMatch, Map<String, String> actual) {
        if (responseBody == null || responseBody.isBlank()) {
            return false;
        }
        try {
            JsonNode root = MAPPER.readTree(responseBody);
            boolean allMatched = true;
            for (Map.Entry<String, String> entry : expectedMatch.entrySet()) {
                JsonNode node = resolvePath(root, entry.getKey());
                String actualValue = node == null ? null : node.asText();
                if (actualValue != null && actualValue.equals(entry.getValue())) {
                    actual.put(entry.getKey(), actualValue);
                } else {
                    LOGGER.debug(
                            "Match failed for '{}': expected '{}' but got '{}'",
                            entry.getKey(),
                            entry.getValue(),
                            actualValue);
                    allMatched = false;
                }
            }
            return allMatched;
        } catch (Exception | LinkageError e) {
            LOGGER.debug("Could not evaluate match against response: {}", e.getMessage());
            return false;
        }
    }

    private static boolean evaluateHeaders(
            Map<String, String> actualHeaders,
            Map<String, String> expectedHeaders,
            Map<String, String> matched) {
        for (Map.Entry<String, String> entry : expectedHeaders.entrySet()) {
            String headerName = entry.getKey();
            String expectedValue = entry.getValue();
            String actualValue =
                    actualHeaders == null ? null : actualHeaders.get(headerName.toLowerCase());
            if (actualValue != null && actualValue.equalsIgnoreCase(expectedValue)) {
                matched.put(headerName, actualValue);
            } else {
                LOGGER.debug(
                        "Match failed for header '{}': expected '{}' but got '{}'",
                        headerName,
                        expectedValue,
                        actualValue);
                return false;
            }
        }
        return true;
    }

    /**
     * Resolves a dot-path or direct field name against a JSON tree (e.g. {@code "admin"} or {@code
     * "data.admin"}). Does NOT support array indices.
     *
     * @param root the parsed JSON tree
     * @param path the field path
     * @return the resolved node, or {@code null} if not found
     */
    private static JsonNode resolvePath(JsonNode root, String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        JsonNode current = root;
        for (String part : path.split("\\.")) {
            if (current == null || !current.isObject()) {
                return null;
            }
            current = current.get(part);
            if (current == null || current.isMissingNode()) {
                return null;
            }
        }
        return current;
    }
}
