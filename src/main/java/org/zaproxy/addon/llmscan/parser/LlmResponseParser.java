/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.llmscan.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.ImportResult;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Parses the raw text returned by an LLM into structured {@link RequestSequence}s.
 *
 * <p>This class deliberately does NOT trust the LLM output blindly:
 *
 * <ul>
 *   <li>it tolerates markdown code fences and leading/trailing prose around the JSON,
 *   <li>it accepts three equivalent top-level shapes ({@code sequences}, a flat {@code requests}
 *       array, or a bare JSON array) so minor prompt-following drift doesn't break everything,
 *   <li>every individual request is validated ({@link HttpRequestSpec#isValid()}) before being
 *       accepted,
 *   <li>malformed entries are collected in {@link ImportResult#getRejected()} instead of aborting
 *       the whole import - one bad item never discards everything else.
 * </ul>
 */
public final class LlmResponseParser {

    private static final Logger LOGGER = LogManager.getLogger(LlmResponseParser.class);

    private static final Pattern CODE_FENCE =
            Pattern.compile("```(?:json)?\\s*([\\s\\S]*?)```", Pattern.CASE_INSENSITIVE);

    private final ObjectMapper mapper = new ObjectMapper();

    public ImportResult parse(String rawLlmText) {
        ImportResult result = new ImportResult();
        result.setRawResponse(rawLlmText);

        LOGGER.info(
                "Parsing LLM response ({} chars)", rawLlmText != null ? rawLlmText.length() : 0);
        LOGGER.debug("Raw LLM response: {}", truncate(rawLlmText));

        String json = extractJson(rawLlmText);
        JsonNode root;
        try {
            root = mapper.readTree(json);
        } catch (Exception e) {
            LOGGER.warn("Failed to parse LLM response as JSON: {}", e.getMessage());
            result.getRejected().add("Could not parse response as JSON: " + e.getMessage());
            return result;
        }

        if (root.has("sequences") && root.get("sequences").isArray()) {
            LOGGER.info(
                    "LLM response contains 'sequences' array ({} items)",
                    root.get("sequences").size());
            for (JsonNode seqNode : root.get("sequences")) {
                result.getSequences().add(parseSequence(seqNode, result));
            }
        } else if (root.has("requests") && root.get("requests").isArray()) {
            LOGGER.info(
                    "LLM response contains 'requests' array ({} items)",
                    root.get("requests").size());
            RequestSequence seq = new RequestSequence();
            seq.setName("default");
            populateRequests(root.get("requests"), seq, result);
            result.getSequences().add(seq);
        } else if (root.isArray()) {
            LOGGER.info("LLM response is a bare JSON array ({} items)", root.size());
            RequestSequence seq = new RequestSequence();
            seq.setName("default");
            populateRequests(root, seq, result);
            result.getSequences().add(seq);
        } else {
            LOGGER.warn("LLM response top-level JSON does not match expected schema");
            result.getRejected()
                    .add(
                            "Top-level JSON did not match the expected schema (expected "
                                    + "'sequences', 'requests', or a plain array).");
        }

        logParseSummary(result);
        return result;
    }

    private void logParseSummary(ImportResult result) {
        int totalRequests = result.totalRequestCount();
        LOGGER.info(
                "Parse result: {} sequences, {} total requests, {} rejected",
                result.getSequences().size(),
                totalRequests,
                result.getRejected().size());
        for (RequestSequence seq : result.getSequences()) {
            LOGGER.info("  Sequence '{}': {} requests", seq.getName(), seq.getRequests().size());
            for (HttpRequestSpec spec : seq.getRequests()) {
                LOGGER.debug(
                        "    {} {} body={}",
                        spec.getMethod(),
                        spec.getUrl(),
                        spec.getBody() != null ? truncate(spec.getBody()) : "null");
            }
        }
        for (String rejected : result.getRejected()) {
            LOGGER.warn("  Rejected: {}", rejected);
        }
    }

    private String truncate(String s) {
        return s == null ? "" : (s.length() > 500 ? s.substring(0, 500) + "..." : s);
    }

    private RequestSequence parseSequence(JsonNode seqNode, ImportResult result) {
        RequestSequence seq = new RequestSequence();
        seq.setName(seqNode.path("name").asText("unnamed-sequence"));
        JsonNode requests = seqNode.path("requests");
        if (requests.isArray()) {
            populateRequests(requests, seq, result);
        } else {
            result.getRejected().add("Sequence '" + seq.getName() + "' has no 'requests' array.");
        }
        return seq;
    }

    private void populateRequests(JsonNode arrayNode, RequestSequence seq, ImportResult result) {
        for (JsonNode reqNode : arrayNode) {
            HttpRequestSpec spec = new HttpRequestSpec();
            spec.setMethod(reqNode.path("method").asText("GET"));
            spec.setUrl(reqNode.hasNonNull("url") ? reqNode.get("url").asText() : null);
<<<<<<< HEAD
            spec.setBody(bodyAsString(reqNode.get("body")));
=======
<<<<<<< HEAD
            spec.setBody(bodyAsString(reqNode.get("body")));
=======
            spec.setBody(reqNode.hasNonNull("body") ? reqNode.get("body").asText() : null);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
            spec.setNote(reqNode.hasNonNull("note") ? reqNode.get("note").asText() : null);

            Map<String, String> headers = new LinkedHashMap<>();
            JsonNode headersNode = reqNode.path("headers");
            if (headersNode.isObject()) {
                java.util.Iterator<String> fieldNames = headersNode.fieldNames();
                while (fieldNames.hasNext()) {
                    String fieldName = fieldNames.next();
                    headers.put(fieldName, headersNode.get(fieldName).asText());
                }
            }
            spec.setHeaders(headers);

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
            Map<String, String> extract = new LinkedHashMap<>();
            JsonNode extractNode = reqNode.path("extract");
            if (extractNode.isObject()) {
                java.util.Iterator<String> extractFields = extractNode.fieldNames();
                while (extractFields.hasNext()) {
                    String cacheAlias = extractFields.next();
                    String responsePath = extractNode.get(cacheAlias).asText();
                    if (responsePath != null && !responsePath.isBlank()) {
                        extract.put(cacheAlias, responsePath);
                    }
                }
            }
            spec.setExtract(extract);

            // Version mới: "match": {"matching": "<chuỗi mô tả cách match>"} hoặc "match":
            // "<chuỗi>".
            // Legacy: "match": {"field": "expected", ...} (matching thủ công).
            JsonNode matchNode = reqNode.path("match");
            String matching = parseMatching(matchNode);
            spec.setMatching(matching);
            Map<String, String> match = new LinkedHashMap<>();
            if (matchNode.isObject()) {
                // Nếu object chỉ chứa key "matching" thì đó là form mới -> không coi là legacy map.
                boolean isNewForm =
                        matchNode.has("matching")
                                && matchNode.size() == 1
                                && matchNode.get("matching").isTextual();
                if (!isNewForm) {
                    java.util.Iterator<String> matchFields = matchNode.fieldNames();
                    while (matchFields.hasNext()) {
                        String matchField = matchFields.next();
                        if ("matching".equals(matchField)) {
                            continue;
                        }
                        JsonNode matchValue = matchNode.get(matchField);
                        if (matchValue != null
                                && matchValue.isValueNode()
                                && !matchValue.isNull()) {
                            match.put(matchField, matchValue.asText());
                        }
                    }
                }
            }
            spec.setMatch(match);
            spec.setMatchStatus(parseMatchStatus(reqNode.path("match_status")));
            spec.setMatchHeaders(parseMatchHeaders(reqNode.path("match_headers")));

<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
            if (spec.isValid()) {
                seq.getRequests().add(spec);
            } else {
                result.getRejected()
                        .add(
                                "Rejected invalid request in sequence '"
                                        + seq.getName()
                                        + "': "
                                        + reqNode);
            }
        }
    }

    /**
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
     * Parses the new {@code match} description form: {@code {"matching": "<mô tả>"}} hoặc plain
     * string. Trả về {@code null} nếu không có mô tả (ví dụ {@code {}} hoặc legacy map thuần).
     */
    private String parseMatching(JsonNode matchNode) {
        if (matchNode == null || matchNode.isNull() || matchNode.isMissingNode()) {
            return null;
        }
        if (matchNode.isTextual()) {
            String text = matchNode.asText().trim();
            return text.isEmpty() ? null : text;
        }
        if (matchNode.isObject() && matchNode.has("matching")) {
            JsonNode inner = matchNode.get("matching");
            if (inner != null && inner.isTextual()) {
                String text = inner.asText().trim();
                return text.isEmpty() ? null : text;
            }
        }
        return null;
    }

    /**
     * Parses the optional {@code match_status} field. Accepts a JSON number or a numeric string
     * (e.g. {@code 200} or {@code "200"}); anything non-numeric is ignored.
     */
    private Integer parseMatchStatus(JsonNode statusNode) {
        if (statusNode == null || statusNode.isNull() || statusNode.isMissingNode()) {
            return null;
        }
        if (statusNode.isNumber()) {
            return statusNode.asInt();
        }
        String text = statusNode.asText().trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Integer.valueOf(text);
        } catch (NumberFormatException e) {
            LOGGER.warn("Ignoring non-numeric match_status '{}'", text);
            return null;
        }
    }

    /**
     * Parses the optional {@code match_headers} object (header name -> expected value) for
     * vulnerability confirmation.
     */
    private Map<String, String> parseMatchHeaders(JsonNode headersNode) {
        Map<String, String> matchHeaders = new LinkedHashMap<>();
        if (headersNode == null || !headersNode.isObject()) {
            return matchHeaders;
        }
        java.util.Iterator<String> fieldNames = headersNode.fieldNames();
        while (fieldNames.hasNext()) {
            String headerName = fieldNames.next();
            JsonNode headerValue = headersNode.get(headerName);
            if (headerValue != null && headerValue.isValueNode() && !headerValue.isNull()) {
                matchHeaders.put(headerName, headerValue.asText());
            }
        }
        return matchHeaders;
    }

    /**
     * Extracts the request body as a raw string. The LLM may emit {@code body} either as a JSON
     * string (already escaped) or as a JSON object/array. For non-string bodies the node is
     * serialized back to JSON so the body is never lost (calling {@code asText()} on an object node
     * would return an empty string and silently drop the body).
     */
    private String bodyAsString(JsonNode bodyNode) {
        if (bodyNode == null || bodyNode.isNull() || bodyNode.isMissingNode()) {
            return null;
        }
        if (bodyNode.isTextual()) {
            return bodyNode.asText();
        }
        return bodyNode.toString();
    }

    /**
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
     * Strips markdown fences / surrounding prose so a lenient JSON parse is more likely to succeed.
     */
    private String extractJson(String raw) {
        if (raw == null) {
            return "{}";
        }
        Matcher m = CODE_FENCE.matcher(raw);
        if (m.find()) {
            return m.group(1).trim();
        }
        String trimmed = raw.trim();
        int start = Math.min(indexOfOrMax(trimmed, '{'), indexOfOrMax(trimmed, '['));
        int end = Math.max(trimmed.lastIndexOf('}'), trimmed.lastIndexOf(']'));
        if (start != Integer.MAX_VALUE && end > start) {
            return trimmed.substring(start, end + 1);
        }
        return trimmed;
    }

    private int indexOfOrMax(String s, char c) {
        int i = s.indexOf(c);
        return i < 0 ? Integer.MAX_VALUE : i;
    }
}
