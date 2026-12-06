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

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import com.fasterxml.jackson.core.json.JsonReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final Pattern THINK_BLOCK =
            Pattern.compile("<think>[\\s\\S]*?</think>", Pattern.CASE_INSENSITIVE);

    /** {@code ${name}} and {@code {{ name }}} variants, normalised to {@code {{name}}}. */
    private static final Pattern ALT_PLACEHOLDER =
            Pattern.compile(
                    "\\$\\{\\s*([a-zA-Z_][a-zA-Z0-9_.-]*)\\s*\\}|\\{\\{\\s*([a-zA-Z_][a-zA-Z0-9_.-]*)\\s*\\}\\}");

    /** Single-brace path templates copied from the spec, e.g. {@code /api/Service/{id}}. */
    private static final Pattern SINGLE_BRACE =
            Pattern.compile("(?<!\\{)\\{([a-zA-Z_][a-zA-Z0-9_.-]*)\\}(?!\\})");

    private static final String[] SEQUENCES_KEYS = {
        "sequences", "scenarios", "test_cases", "testCases", "attacks", "plans", "tests"
    };
    private static final String[] REQUESTS_KEYS = {"requests", "steps", "calls", "flow"};
    private static final String[] URL_KEYS = {"url", "endpoint", "uri", "path"};
    private static final String[] BODY_KEYS = {
        "body", "payload", "data", "json", "request_body", "requestBody"
    };
    private static final String[] EXTRACT_KEYS = {"extract", "save", "capture", "store"};
    private static final String[] MATCH_KEYS = {"match", "verify", "expect", "assert"};

    private final ObjectMapper mapper =
            JsonMapper.builder()
                    .enable(JsonReadFeature.ALLOW_JAVA_COMMENTS)
                    .enable(JsonReadFeature.ALLOW_YAML_COMMENTS)
                    .enable(JsonReadFeature.ALLOW_TRAILING_COMMA)
                    .enable(JsonReadFeature.ALLOW_SINGLE_QUOTES)
                    .enable(JsonReadFeature.ALLOW_UNQUOTED_FIELD_NAMES)
                    .enable(JsonReadFeature.ALLOW_BACKSLASH_ESCAPING_ANY_CHARACTER)
                    .build();

    /** Parses an LLM response; relative URLs are rejected because no base URL is known. */
    public ImportResult parse(String rawLlmText) {
        return parse(rawLlmText, null);
    }

    /**
     * Parses an LLM response. Relative URLs (e.g. {@code /api/Service/1}) are resolved against
     * {@code baseUrl} (the scan target) when it is given, since small models often drop the host.
     */
    public ImportResult parse(String rawLlmText, String baseUrl) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
    private final ObjectMapper mapper = new ObjectMapper();

    public ImportResult parse(String rawLlmText) {
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        ImportResult result = new ImportResult();
        result.setRawResponse(rawLlmText);

        LOGGER.info(
                "Parsing LLM response ({} chars)", rawLlmText != null ? rawLlmText.length() : 0);
        LOGGER.debug("Raw LLM response: {}", truncate(rawLlmText));

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        JsonNode root = readLenient(rawLlmText);
        if (root == null) {
            LOGGER.warn("Failed to parse LLM response as JSON");
            result.getRejected().add("Could not parse response as JSON (no JSON value found)");
            return result;
        }
        // Some models wrap the payload: {"result": {...}} / {"data": {...}} / ["..."].
        root = unwrap(root);

        JsonNode sequences = firstArray(root, SEQUENCES_KEYS);
        JsonNode requests = firstArray(root, REQUESTS_KEYS);
        if (sequences != null && !looksLikeRequests(sequences)) {
            LOGGER.info("LLM response contains a sequences array ({} items)", sequences.size());
            for (JsonNode seqNode : sequences) {
                result.getSequences().add(parseSequence(seqNode, result, baseUrl));
            }
        } else if (sequences != null || requests != null) {
            JsonNode flat = requests != null ? requests : sequences;
            LOGGER.info("LLM response contains a flat requests array ({} items)", flat.size());
            RequestSequence seq = new RequestSequence();
            seq.setName("default");
            populateRequests(flat, seq, result, baseUrl);
            result.getSequences().add(seq);
        } else if (root.isArray()) {
            LOGGER.info("LLM response is a bare JSON array ({} items)", root.size());
            if (looksLikeRequests(root)) {
                RequestSequence seq = new RequestSequence();
                seq.setName("default");
                populateRequests(root, seq, result, baseUrl);
                result.getSequences().add(seq);
            } else {
                for (JsonNode seqNode : root) {
                    result.getSequences().add(parseSequence(seqNode, result, baseUrl));
                }
            }
        } else if (isRequestNode(root)) {
            RequestSequence seq = new RequestSequence();
            seq.setName("default");
            populateRequests(mapper.createArrayNode().add(root), seq, result, baseUrl);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private RequestSequence parseSequence(JsonNode seqNode, ImportResult result, String baseUrl) {
        RequestSequence seq = new RequestSequence();
        seq.setName(
                firstText(seqNode, "name", "title", "id", "scenario").orElse("unnamed-sequence"));
        JsonNode requests = firstArray(seqNode, REQUESTS_KEYS);
        if (requests == null && seqNode.isArray()) {
            requests = seqNode;
        }
        if (requests != null) {
            populateRequests(requests, seq, result, baseUrl);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
    private RequestSequence parseSequence(JsonNode seqNode, ImportResult result) {
        RequestSequence seq = new RequestSequence();
        seq.setName(seqNode.path("name").asText("unnamed-sequence"));
        JsonNode requests = seqNode.path("requests");
        if (requests.isArray()) {
            populateRequests(requests, seq, result);
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        } else {
            result.getRejected().add("Sequence '" + seq.getName() + "' has no 'requests' array.");
        }
        return seq;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private void populateRequests(
            JsonNode arrayNode, RequestSequence seq, ImportResult result, String baseUrl) {
        for (JsonNode reqNode : arrayNode) {
            if (!reqNode.isObject()) {
                result.getRejected()
                        .add("Skipped non-object request in '" + seq.getName() + "': " + reqNode);
                continue;
            }
            HttpRequestSpec spec = new HttpRequestSpec();
            String method = firstText(reqNode, "method", "http_method", "verb").orElse("GET");
            String url = firstText(reqNode, URL_KEYS).orElse(null);
            // "method": "POST /api/x" (method and url merged) is a common drift.
            if (url == null && method.trim().contains(" ")) {
                String[] parts = method.trim().split("\\s+", 2);
                method = parts[0];
                url = parts[1];
            }
            spec.setMethod(method.trim());
            spec.setUrl(normalizeUrl(url, baseUrl));
            spec.setBody(bodyAsString(firstNode(reqNode, BODY_KEYS)));
            spec.setNote(firstText(reqNode, "note", "description", "comment").orElse(null));

            Map<String, String> headers = parseHeaders(reqNode.get("headers"));
            spec.setHeaders(headers);

            spec.setExtract(parseExtract(firstNode(reqNode, EXTRACT_KEYS)));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

            // Version mới: "match": {"matching": "<chuỗi mô tả cách match>"} hoặc "match":
            // "<chuỗi>".
            // Legacy: "match": {"field": "expected", ...} (matching thủ công).
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            JsonNode matchNode = firstNode(reqNode, MATCH_KEYS);
            if (matchNode == null) {
                matchNode = mapper.missingNode();
            }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            JsonNode matchNode = reqNode.path("match");
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
<<<<<<< HEAD
                    Iterator<String> matchFields = matchNode.fieldNames();
=======
                    java.util.Iterator<String> matchFields = matchNode.fieldNames();
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return normalizePlaceholders(bodyNode.asText());
        }
        return normalizePlaceholders(bodyNode.toString());
    }

    // ------------------------------------------------------------------
    // Lenient JSON reading
    // ------------------------------------------------------------------

    /**
     * Finds and parses the JSON value inside free-form LLM text. Handles markdown fences, leading
     * and trailing prose, {@code <think>} blocks, comments, trailing commas, single quotes and
     * output that was cut off by the token limit (open brackets/strings are closed, and a dangling
     * incomplete element is dropped).
     *
     * @return the parsed node, or {@code null} if nothing could be recovered
     */
    JsonNode readLenient(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String text = THINK_BLOCK.matcher(raw).replaceAll("");
        List<String> candidates = new ArrayList<>();
        Matcher fence = CODE_FENCE.matcher(text);
        while (fence.find()) {
            candidates.add(fence.group(1).trim());
        }
        // An unterminated fence (truncated answer) is not matched above.
        int open = text.lastIndexOf("```");
        if (open >= 0 && candidates.isEmpty()) {
            candidates.add(text.substring(open + 3).replaceFirst("^(?i)json", "").trim());
        }
        candidates.add(text.trim());

        for (String candidate : candidates) {
            JsonNode node = parseCandidate(candidate);
            if (node != null) {
                return node;
            }
        }
        return null;
    }

    private JsonNode parseCandidate(String candidate) {
        int start = Math.min(indexOfOrMax(candidate, '{'), indexOfOrMax(candidate, '['));
        if (start == Integer.MAX_VALUE) {
            return null;
        }
        String fromStart = candidate.substring(start);
        int end = findBalancedEnd(fromStart);
        if (end > 0) {
            JsonNode node = tryRead(fromStart.substring(0, end + 1));
            if (node != null && (node.isContainerNode())) {
                return node;
            }
        }
        return repairTruncated(fromStart);
    }

    private JsonNode tryRead(String json) {
        try {
            return mapper.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }

    /** Index of the bracket closing the value that starts at 0, or -1 if it is never closed. */
    private static int findBalancedEnd(String s) {
        int depth = 0;
        boolean inString = false;
        char quote = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                inString = true;
                quote = c;
            } else if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    /**
     * Closes whatever a truncated response left open. The element the model was in the middle of
     * writing (half a request/body) is dropped rather than sent in a corrupted state.
     */
    private JsonNode repairTruncated(String s) {
        String current = s;
        for (int attempt = 0; attempt < 60 && !current.isBlank(); attempt++) {
            if (endsCleanly(current)) {
                JsonNode node = tryRead(closeOpenStructures(current));
                if (node != null && node.isContainerNode()) {
                    LOGGER.info(
                            "Recovered truncated LLM JSON after dropping {} chars",
                            s.length() - current.length());
                    return node;
                }
            }
            int cut = lastArrayElementBoundary(current);
            if (cut <= 0) {
                cut = Math.max(current.lastIndexOf(','), current.lastIndexOf('{'));
            }
            if (cut <= 0) {
                return null;
            }
            current = current.substring(0, cut);
        }
        return null;
    }

    /** Not inside a string and the last token closes a value ({@code }} or {@code ]}). */
    private static boolean endsCleanly(String s) {
        if (endsInsideString(s)) {
            return false;
        }
        String t = s.stripTrailing();
        return !t.isEmpty() && (t.endsWith("}") || t.endsWith("]"));
    }

    /** Index of the last ',' that separates elements of an array (outside strings), or -1. */
    private static int lastArrayElementBoundary(String s) {
        java.util.ArrayDeque<Character> stack = new java.util.ArrayDeque<>();
        int last = -1;
        boolean inString = false;
        char quote = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                }
            } else if (c == '"' || c == '\'') {
                inString = true;
                quote = c;
            } else if (c == '{' || c == '[') {
                stack.push(c);
            } else if ((c == '}' || c == ']') && !stack.isEmpty()) {
                stack.pop();
            } else if (c == ',' && !stack.isEmpty() && stack.peek() == '[') {
                last = i;
            }
        }
        return last;
    }

    private static boolean endsInsideString(String s) {
        boolean inString = false;
        char quote = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                }
            } else if (c == '"' || c == '\'') {
                inString = true;
                quote = c;
            }
        }
        return inString;
    }

    private static String closeOpenStructures(String s) {
        StringBuilder closers = new StringBuilder();
        boolean inString = false;
        char quote = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                inString = true;
                quote = c;
            } else if (c == '{') {
                closers.append('}');
            } else if (c == '[') {
                closers.append(']');
            } else if ((c == '}' || c == ']') && closers.length() > 0) {
                closers.setLength(closers.length() - 1);
            }
        }
        StringBuilder out = new StringBuilder(s);
        if (inString) {
            out.append(quote);
        }
        String trimmed = out.toString().replaceAll("[,:\\s]+$", "");
        // A key left without its value ("name") cannot be closed validly; the caller will retry
        // from a shorter prefix.
        return trimmed + closers.reverse();
    }

    private static JsonNode unwrap(JsonNode root) {
        JsonNode current = root;
        for (int depth = 0; depth < 3 && current.isObject() && current.size() == 1; depth++) {
            JsonNode only = current.elements().next();
            if (only.isContainerNode()
                    && firstArray(current, SEQUENCES_KEYS) == null
                    && firstArray(current, REQUESTS_KEYS) == null) {
                current = only;
            } else {
                break;
            }
        }
        return current;
    }

    // ------------------------------------------------------------------
    // Field helpers (key aliases)
    // ------------------------------------------------------------------

    private static JsonNode firstNode(JsonNode node, String... keys) {
        for (String key : keys) {
            JsonNode value = node.get(key);
            if (value != null && !value.isNull()) {
                return value;
            }
        }
        return null;
    }

    private static JsonNode firstArray(JsonNode node, String... keys) {
        if (node == null || !node.isObject()) {
            return null;
        }
        for (String key : keys) {
            JsonNode value = node.get(key);
            if (value != null && value.isArray()) {
                return value;
            }
        }
        return null;
    }

    private static java.util.Optional<String> firstText(JsonNode node, String... keys) {
        for (String key : keys) {
            JsonNode value = node.get(key);
            if (value != null && value.isValueNode() && !value.isNull()) {
                String text = value.asText().trim();
                if (!text.isEmpty()) {
                    return java.util.Optional.of(text);
                }
            }
        }
        return java.util.Optional.empty();
    }

    private static boolean isRequestNode(JsonNode node) {
        return node != null
                && node.isObject()
                && node.has("method")
                && (firstText(node, URL_KEYS).isPresent()
                        || firstText(node, "method").orElse("").contains(" "));
    }

    /** True when the array holds requests directly rather than sequences containing requests. */
    private static boolean looksLikeRequests(JsonNode array) {
        for (JsonNode item : array) {
            if (isRequestNode(item)) {
                return true;
            }
            if (item.isObject() && firstArray(item, REQUESTS_KEYS) != null) {
                return false;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Value normalisation
    // ------------------------------------------------------------------

    /**
     * Normalises placeholders and resolves a relative URL against the scan target. Returns the
     * input unchanged when it is already absolute or no base URL is known.
     */
    String normalizeUrl(String url, String baseUrl) {
        if (url == null) {
            return null;
        }
        String result = normalizePlaceholders(url.trim());
        result = SINGLE_BRACE.matcher(result).replaceAll("{{$1}}");
        String lower = result.toLowerCase();
        if (baseUrl == null
                || baseUrl.isBlank()
                || lower.startsWith("http://")
                || lower.startsWith("https://")
                || lower.startsWith("{{")) {
            return result;
        }
        if (result.contains("://")) {
            return result; // other schemes stay invalid on purpose
        }
        String base = baseUrl.trim().replaceAll("/+$", "");
        // Avoid duplicating a base path: base=http://h/api and url=/api/x.
        try {
            String basePath = URI.create(base).getPath();
            String rel = result.startsWith("/") ? result : "/" + result;
            if (basePath != null && !basePath.isEmpty() && rel.startsWith(basePath + "/")) {
                base = base.substring(0, base.length() - basePath.length());
            }
            return base + rel;
        } catch (IllegalArgumentException e) {
            return base + (result.startsWith("/") ? result : "/" + result);
        }
    }

    private static String normalizePlaceholders(String input) {
        Matcher m = ALT_PLACEHOLDER.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String name = m.group(1) != null ? m.group(1) : m.group(2);
            m.appendReplacement(sb, Matcher.quoteReplacement("{{" + name + "}}"));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Headers as an object, an array of {name,value} objects, or "Name: value" strings. */
    private Map<String, String> parseHeaders(JsonNode headersNode) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (headersNode == null || headersNode.isNull()) {
            return headers;
        }
        if (headersNode.isObject()) {
            Iterator<String> fieldNames = headersNode.fieldNames();
            while (fieldNames.hasNext()) {
                String name = fieldNames.next();
                headers.put(name, normalizePlaceholders(scalarText(headersNode.get(name))));
            }
        } else if (headersNode.isArray()) {
            for (JsonNode item : headersNode) {
                if (item.isObject()) {
                    String name = firstText(item, "name", "key", "header").orElse(null);
                    String value = firstText(item, "value", "val").orElse("");
                    if (name != null) {
                        headers.put(name, normalizePlaceholders(value));
                    }
                } else if (item.isTextual() && item.asText().contains(":")) {
                    String[] parts = item.asText().split(":", 2);
                    headers.put(parts[0].trim(), normalizePlaceholders(parts[1].trim()));
                }
            }
        }
        return headers;
    }

    /** extract as {alias: path}, or a list of response paths (alias == last path segment). */
    private Map<String, String> parseExtract(JsonNode extractNode) {
        Map<String, String> extract = new LinkedHashMap<>();
        if (extractNode == null || extractNode.isNull()) {
            return extract;
        }
        if (extractNode.isObject()) {
            Iterator<String> aliases = extractNode.fieldNames();
            while (aliases.hasNext()) {
                String alias = aliases.next();
                String path = scalarText(extractNode.get(alias)).trim();
                if (!path.isBlank()) {
                    extract.put(alias, path);
                }
            }
        } else if (extractNode.isArray()) {
            for (JsonNode item : extractNode) {
                if (item.isTextual() && !item.asText().isBlank()) {
                    String path = item.asText().trim();
                    extract.put(path.substring(path.lastIndexOf('.') + 1), path);
                }
            }
        } else if (extractNode.isTextual() && !extractNode.asText().isBlank()) {
            String path = extractNode.asText().trim();
            extract.put(path.substring(path.lastIndexOf('.') + 1), path);
        }
        return extract;
    }

    private static String scalarText(JsonNode node) {
        if (node == null || node.isNull()) {
            return "";
        }
        return node.isValueNode() ? node.asText() : node.toString();
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    private int indexOfOrMax(String s, char c) {
        int i = s.indexOf(c);
        return i < 0 ? Integer.MAX_VALUE : i;
    }
}
