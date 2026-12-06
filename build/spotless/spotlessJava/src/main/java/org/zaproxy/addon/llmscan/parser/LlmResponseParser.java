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
            spec.setBody(reqNode.hasNonNull("body") ? reqNode.get("body").asText() : null);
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
