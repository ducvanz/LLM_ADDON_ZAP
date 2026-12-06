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
package org.zaproxy.addon.llmscan.convert;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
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
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

/**
 * A temporary in-memory cache that stores key-value pairs extracted from HTTP responses during
 * sequential request execution.
 *
 * <p>After each request is executed, its JSON response body is parsed and selected fields are
 * stored in the cache. Each request defines in its {@code extract} map which response fields to
 * capture and under what alias names to store them. The extract map uses the cache alias name as
 * key and the JSON field path as value - the field path supports both simple top-level field names
 * (e.g. {@code "token"}) and dot-path notation for nested fields (e.g. {@code "data.token"}). Only
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
<<<<<<< HEAD
 * fields explicitly listed in the {@code extract} map are cached. If a value is absent from its
 * originating response, the mapping may be recovered from a later response in the same sequence
 * when its identity field matches the original request.
=======
 * fields explicitly listed in the {@code extract} map are cached - nothing is auto-extracted.
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 *
 * <p>Subsequent requests can reference cached values using {@code {{key}}} placeholders (double
 * curly braces) in their URL, headers, or body - these placeholders are resolved against the cache
 * before the request is sent.
 *
 * <p>Example flow:
 *
 * <pre>
 * Request 1: POST /login -> {"auth_token": "abc123"}
 *   extract: {"alice_token": "auth_token"}
 *   -> cache.put("alice_token", "abc123")
 *
 * Request 2: GET /users/{{alice_token}}/profile
 *   -> cache resolves {{alice_token}} to "abc123"
 *   -> actual URL: GET /users/abc123/profile
 * </pre>
 */
public final class RequestCache {

    private static final Logger LOGGER = LogManager.getLogger(RequestCache.class);
    private static final Pattern PLACEHOLDER =
            Pattern.compile("\\{\\{([a-zA-Z_][a-zA-Z0-9_.-]*)\\}\\}");

    private final Map<String, String> store = new LinkedHashMap<>();
<<<<<<< HEAD
    private final Map<String, String> sessionHeaders = new LinkedHashMap<>();
    private final Map<String, String> capturedCookies = new LinkedHashMap<>();
=======
<<<<<<< HEAD
    private final Map<String, String> sessionHeaders = new LinkedHashMap<>();
    private final Map<String, String> capturedCookies = new LinkedHashMap<>();
=======
<<<<<<< HEAD
    private final Map<String, String> sessionHeaders = new LinkedHashMap<>();
    private final Map<String, String> capturedCookies = new LinkedHashMap<>();
=======
<<<<<<< HEAD
    private final Map<String, String> sessionHeaders = new LinkedHashMap<>();
    private final Map<String, String> capturedCookies = new LinkedHashMap<>();
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private final Map<String, PendingMapping> pendingMappings = new LinkedHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();
    private final Consumer<Map<String, String>> observer;

    public RequestCache() {
        this(null);
    }

    /** Creates a cache that publishes a snapshot after each update. */
    public RequestCache(Consumer<Map<String, String>> observer) {
        this.observer = observer;
        publishSnapshot();
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Session headers (e.g. {@code Authorization: Bearer ...}) that the executor adds to every
     * request in the sequence when the request does not already set them. Empty by default.
     */
    public void setSessionHeaders(Map<String, String> headers) {
        sessionHeaders.clear();
        if (headers != null) {
            sessionHeaders.putAll(headers);
        }
    }

    public Map<String, String> getSessionHeaders() {
        return sessionHeaders;
    }

    /**
     * Records cookies from {@code Set-Cookie} response headers so a login step can reuse them as
     * the session. Each value is parsed up to the first {@code ;} (the {@code name=value} pair).
     */
    public void captureSetCookies(List<String> setCookieHeaders) {
        if (setCookieHeaders == null) {
            return;
        }
        for (String header : setCookieHeaders) {
            if (header == null) {
                continue;
            }
            String pair = header.split(";", 2)[0].strip();
            int eq = pair.indexOf('=');
            if (eq > 0) {
                capturedCookies.put(pair.substring(0, eq).strip(), pair.substring(eq + 1).strip());
            }
        }
    }

    /** Cookies captured from responses so far (empty when none were set). */
    public Map<String, String> getCapturedCookies() {
        return capturedCookies;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Registers sequence mappings so an alias can be recovered from a later matching response. */
    public void registerPendingMappings(RequestSequence sequence) {
        pendingMappings.clear();
        if (sequence == null) return;
        for (HttpRequestSpec request : sequence.getRequests()) {
            Map<String, String> anchors = identityAnchors(request.getBody());
            for (Map.Entry<String, String> mapping : request.getExtract().entrySet()) {
                if (!store.containsKey(mapping.getKey())) {
                    pendingMappings.putIfAbsent(
                            mapping.getKey(), new PendingMapping(mapping.getValue(), anchors));
                }
            }
        }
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
=======
=======
    private final ObjectMapper mapper = new ObjectMapper();
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    /**
     * Stores a key-value pair in the cache. If the key already exists, the new value overwrites the
     * old one.
     *
     * @param key the cache key (e.g. "token", "userId")
     * @param value the string value to store
     */
    public void put(String key, String value) {
        if (key != null && !key.isBlank() && value != null) {
            String oldValue = store.put(key, value);
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
<<<<<<< HEAD
            pendingMappings.remove(key);
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            if (oldValue != null) {
                LOGGER.debug("Cache updated: {} = {} (was {})", key, value, oldValue);
            } else {
                LOGGER.debug("Cache stored: {} = {}", key, value);
            }
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
<<<<<<< HEAD
            publishSnapshot();
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        }
    }

    /**
     * Retrieves a value from the cache.
     *
     * @param key the cache key
     * @return the cached value, or {@code null} if not found
     */
    public String get(String key) {
        return store.get(key);
    }

    /**
     * Checks whether the cache contains a value for the given key.
     *
     * @param key the cache key
     * @return true if a value is cached for this key
     */
    public boolean containsKey(String key) {
        return store.containsKey(key);
    }

    /**
     * Resolves all {@code {{key}}} placeholders (double curly braces) in the given string using
     * cached values. Placeholders whose keys are not found in the cache are left as-is.
     *
     * @param input the string containing optional placeholders
     * @return the string with placeholders replaced by cached values
     */
    public String resolve(String input) {
        if (input == null || input.isBlank()) {
            return input;
        }
        Matcher m = PLACEHOLDER.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String key = m.group(1);
            String value = store.get(key);
            if (value != null) {
                LOGGER.debug("Resolved placeholder {{{}}} -> {}", key, value);
                m.appendReplacement(sb, Matcher.quoteReplacement(value));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Parses a JSON response body and extracts all top-level scalar fields (string, number,
     * boolean) into the cache. Nested objects and arrays are ignored - only flat key-value pairs at
     * the root level are captured.
     *
     * <p>When no extractMapping is provided, all scalar top-level fields are auto-extracted (legacy
     * mode). When an extractMapping IS provided and non-empty, only the fields listed in the
     * mapping are extracted, using the mapping values as cache keys.
     *
     * @param responseBody the raw JSON response body
     */
    public void extractFromResponse(String responseBody) {
        extractFromResponse(responseBody, null);
    }

    /**
     * Parses a JSON response body and extracts fields into the cache.
     *
     * <p>When {@code extractMapping} is null or empty, all top-level scalar fields (string, number,
     * boolean) are auto-extracted under their original names (legacy mode).
     *
     * <p>When {@code extractMapping} is non-empty, ONLY the fields listed in the mapping are
     * extracted. The mapping keys are the cache alias names and the values are the JSON paths
     * (dot-path notation like {@code "data.token"} or simple field names like {@code "auth_token"})
     * from which the values are taken. Only scalar leaf values are captured.
     *
     * <p>Example:
     *
     * <pre>
     * extractMapping = {"alice_token": "auth_token", "resource_id": "data.id"}
     * Response: {"auth_token": "xyz", "data": {"id": 42}}
     *   -> cache: {"alice_token": "xyz", "resource_id": "42"}
     * </pre>
     *
     * @param responseBody the raw JSON response body
     * @param extractMapping optional map of response JSON path to cache alias (may be null or
     *     empty)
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
     * @return aliases recovered from earlier requests in this sequence
     */
    public List<String> extractFromResponse(
            String responseBody, Map<String, String> extractMapping) {
        List<String> deferredAliases = new ArrayList<>();
        if (responseBody == null || responseBody.isBlank()) {
            return deferredAliases;
        }
        try {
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
            JsonNode root = readBody(responseBody);
            if (!root.isObject() && !root.isArray()) {
                // Plain-text / bare-JSON-string responses (e.g. an API that returns just the JWT):
                // a single requested alias receives the whole value.
                if (extractMapping != null
                        && extractMapping.size() == 1
                        && root.isValueNode()
                        && !root.asText().isBlank()
                        && root.asText().length() <= 4096) {
                    put(extractMapping.keySet().iterator().next(), root.asText().trim());
                } else {
                    LOGGER.debug("Response is not a JSON object, skipping cache extraction");
                }
                return deferredAliases;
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
            JsonNode root = mapper.readTree(responseBody);
            if (!root.isObject() && !root.isArray()) {
                LOGGER.debug("Response is not a JSON object, skipping cache extraction");
                return deferredAliases;
=======
     */
    public void extractFromResponse(String responseBody, Map<String, String> extractMapping) {
        if (responseBody == null || responseBody.isBlank()) {
            return;
        }
        try {
            JsonNode root = mapper.readTree(responseBody);
            if (!root.isObject()) {
                LOGGER.debug("Response is not a JSON object, skipping cache extraction");
                return;
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            }

            if (extractMapping == null || extractMapping.isEmpty()) {

                Iterator<String> fieldNames = root.fieldNames();
                while (fieldNames.hasNext()) {
                    String fieldName = fieldNames.next();
                    JsonNode fieldNode = root.get(fieldName);
                    if (fieldNode.isTextual() || fieldNode.isNumber() || fieldNode.isBoolean()) {
                        put(fieldName, fieldNode.asText());
                    }
                }
            } else {

                for (Map.Entry<String, String> entry : extractMapping.entrySet()) {
                    String cacheKey = entry.getKey();
                    String jsonPath = entry.getValue();
                    JsonNode resolved = resolveJsonPath(root, jsonPath);
                    if (resolved != null
                            && !resolved.isMissingNode()
                            && (resolved.isTextual()
                                    || resolved.isNumber()
                                    || resolved.isBoolean())) {
                        put(cacheKey, resolved.asText());
                    } else {
                        LOGGER.debug(
                                "Extract path '{}' not found or not scalar in response", jsonPath);
                    }
                }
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
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

            List<Map.Entry<String, PendingMapping>> pendingSnapshot =
                    new ArrayList<>(pendingMappings.entrySet());
            for (Map.Entry<String, PendingMapping> entry : pendingSnapshot) {
                String alias = entry.getKey();
                PendingMapping pending = entry.getValue();
                JsonNode match = pending.findIdentityObject(root);
                if (match == null) continue;
                JsonNode resolved = resolveJsonPath(match, pending.jsonPath);
                if (!isScalar(resolved)) {
                    resolved = resolveJsonPath(root, pending.jsonPath);
                }
                if (isScalar(resolved)) {
                    put(alias, resolved.asText());
                    deferredAliases.add(alias);
                    LOGGER.info("Deferred extraction resolved cache alias '{}'", alias);
                }
            }
<<<<<<< HEAD
        } catch (Exception | LinkageError e) {
=======
<<<<<<< HEAD
        } catch (Exception | LinkageError e) {
=======
        } catch (Exception e) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            LOGGER.debug("Could not parse response for cache extraction: {}", e.getMessage());
        }
        return deferredAliases;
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
    /** Parses JSON; a body that is not JSON but a single token-like word is kept as text. */
    private JsonNode readBody(String body) throws java.io.IOException {
        try {
            return mapper.readTree(body);
<<<<<<< HEAD
        } catch (com.fasterxml.jackson.core.JsonProcessingException | LinkageError e) {
            // LinkageError: building the parse exception can fail to load Jackson classes when the
            // add-on was hot-replaced; a non-JSON body must never abort the whole scan.
=======
<<<<<<< HEAD
        } catch (com.fasterxml.jackson.core.JsonProcessingException | LinkageError e) {
            // LinkageError: building the parse exception can fail to load Jackson classes when the
            // add-on was hot-replaced; a non-JSON body must never abort the whole scan.
=======
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String text = body.trim();
            if (!text.isEmpty()
                    && text.length() <= 4096
                    && !text.matches(".*\\s.*")
                    && !text.startsWith("<")) {
                return mapper.getNodeFactory().textNode(text);
            }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            throw new java.io.IOException("Response is not JSON", e);
        }
    }

<<<<<<< HEAD
=======
=======
            throw e;
        }
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static boolean isScalar(JsonNode value) {
        return value != null
                && !value.isMissingNode()
                && (value.isTextual() || value.isNumber() || value.isBoolean());
    }

    private Map<String, String> identityAnchors(String body) {
        Map<String, String> anchors = new LinkedHashMap<>();
        if (body == null || body.isBlank()) return anchors;
        try {
            JsonNode root = mapper.readTree(body);
            String[] preferredNames = {"username", "email", "name"};
            for (String preferred : preferredNames) {
                JsonNode value = findFieldIgnoreCase(root, preferred);
                if (isScalar(value) && !value.asText().isBlank()) {
                    anchors.put(preferred, value.asText());
                    break;
                }
            }
<<<<<<< HEAD
        } catch (Exception | LinkageError e) {
=======
<<<<<<< HEAD
        } catch (Exception | LinkageError e) {
=======
        } catch (Exception e) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            LOGGER.debug("Could not read identity anchor from request body: {}", e.getMessage());
        }
        return anchors;
    }

    private static JsonNode findFieldIgnoreCase(JsonNode node, String fieldName) {
        if (node == null || node.isMissingNode()) return null;
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                JsonNode value = node.get(name);
                if (name.equalsIgnoreCase(fieldName)) return value;
                JsonNode nested = findFieldIgnoreCase(value, fieldName);
                if (nested != null) return nested;
            }
        } else if (node.isArray()) {
            for (JsonNode item : node) {
                JsonNode nested = findFieldIgnoreCase(item, fieldName);
                if (nested != null) return nested;
            }
        }
        return null;
    }

    private static final class PendingMapping {
        private final String jsonPath;
        private final Map<String, String> anchors;

        private PendingMapping(String jsonPath, Map<String, String> anchors) {
            this.jsonPath = jsonPath;
            this.anchors = Map.copyOf(anchors);
        }

        private JsonNode findIdentityObject(JsonNode root) {
            if (anchors.isEmpty()) return null;
            if (root != null && root.isObject()) {
                for (Map.Entry<String, String> anchor : anchors.entrySet()) {
                    JsonNode value = root.get(anchor.getKey());
                    if (value == null) value = findDirectFieldIgnoreCase(root, anchor.getKey());
                    if (isScalar(value) && anchor.getValue().equalsIgnoreCase(value.asText())) {
                        return root;
                    }
                }
                Iterator<JsonNode> children = root.elements();
                while (children.hasNext()) {
                    JsonNode match = findIdentityObject(children.next());
                    if (match != null) return match;
                }
            } else if (root != null && root.isArray()) {
                for (JsonNode item : root) {
                    JsonNode match = findIdentityObject(item);
                    if (match != null) return match;
                }
            }
            return null;
        }

        private static JsonNode findDirectFieldIgnoreCase(JsonNode object, String fieldName) {
            if (object == null || !object.isObject()) return null;
            Iterator<String> names = object.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                if (name.equalsIgnoreCase(fieldName)) return object.get(name);
            }
            return null;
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
=======
=======
        } catch (Exception e) {
            LOGGER.debug("Could not parse response for cache extraction: {}", e.getMessage());
        }
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    /**
     * Resolves a simple dot-path or direct field name against a JSON tree. Supports keys with dots
     * (e.g. {@code "data.token"}, {@code "user.profile.name"}). Does NOT support array indices or
     * special characters.
     *
     * @param root the parsed JSON tree
     * @param path the field path (e.g. "token" or "data.token")
     * @return the resolved JsonNode, or missing node if not found
     */
    private static JsonNode resolveJsonPath(JsonNode root, String path) {
        if (path == null || path.isBlank()) {
            return null;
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
        if (path.contains("|")) {
            for (String alternative : path.split("\\|")) {
                JsonNode node = resolveJsonPath(root, alternative.trim());
                if (isScalar(node)) {
                    return node;
                }
            }
            return null;
        }
        JsonNode exact = walkPath(root, path);
        if (exact != null && !exact.isMissingNode() && !exact.isNull()) {
            return exact;
        }
        // The LLM guesses names when the spec has no response schema ("token" vs "Token" vs
        // "accessToken"): fall back to a case-insensitive search of the last path segment.
        String last = path.substring(path.lastIndexOf('.') + 1).replaceAll("\\[.*?\\]", "");
        if (!last.isBlank()) {
            JsonNode found = findFieldIgnoreCase(root, last);
            if (isScalar(found)) {
                return found;
            }
        }
        return exact;
    }

    /**
     * Walks a dot path. Supports array steps written as {@code items[0]}, {@code items.0}, {@code
     * [0]}, {@code items[-1]} / {@code items.last} (last element) and {@code items[]} (first
     * element); object fields match case-insensitively when there is no exact match.
     */
    private static JsonNode walkPath(JsonNode root, String path) {
        JsonNode current = root;
        for (String rawPart : path.split("\\.")) {
            if (rawPart.isEmpty()) {
                continue;
            }
            String name = rawPart;
            String index = null;
            int bracket = rawPart.indexOf('[');
            if (bracket >= 0 && rawPart.endsWith("]")) {
                name = rawPart.substring(0, bracket);
                index = rawPart.substring(bracket + 1, rawPart.length() - 1).trim();
            }
            if (!name.isEmpty()) {
                if (current != null
                        && current.isArray()
                        && (name.matches("-?\\d+") || name.equals("last"))) {
                    current = arrayItem(current, name);
                } else {
                    current = field(current, name);
                }
            }
            if (index != null) {
                current = arrayItem(current, index.isEmpty() ? "0" : index);
            }
            if (current == null || current.isMissingNode()) {
                return null;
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
        String[] parts = path.split("\\.");
        JsonNode current = root;
        for (String part : parts) {
            if (current == null || current.isMissingNode() || !current.isObject()) {
                return null;
            }
            current = current.get(part);
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        }
        return current;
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
    private static JsonNode field(JsonNode node, String name) {
        if (node == null || !node.isObject()) {
            return null;
        }
        JsonNode value = node.get(name);
        if (value != null) {
            return value;
        }
        Iterator<String> names = node.fieldNames();
        while (names.hasNext()) {
            String candidate = names.next();
            if (candidate.equalsIgnoreCase(name)) {
                return node.get(candidate);
            }
        }
        return null;
    }

    private static JsonNode arrayItem(JsonNode node, String index) {
        if (node == null || !node.isArray() || node.isEmpty()) {
            return null;
        }
        if (index.equals("last") || index.equals("-1")) {
            return node.get(node.size() - 1);
        }
        try {
            return node.get(Integer.parseInt(index));
        } catch (NumberFormatException e) {
            return null;
        }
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Returns the number of entries currently in the cache. */
    public int size() {
        return store.size();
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
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Returns aliases that have not yet been resolved from a matching response. */
    public List<String> getPendingAliases() {
        return List.copyOf(pendingMappings.keySet());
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
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Returns an unmodifiable view of all cached key-value pairs. */
    public Map<String, String> entries() {
        return Map.copyOf(store);
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Removes one value, so a placeholder referencing it is reported as unresolved instead of
     * resolving to an older value (e.g. the seeded session token) when a step fails to refresh it.
     */
    public void remove(String key) {
        if (key != null && store.remove(key) != null) {
            publishSnapshot();
        }
    }

    /** Clears all entries from the cache. */
    public void clear() {
        store.clear();
<<<<<<< HEAD
=======
=======
    /** Clears all entries from the cache. */
    public void clear() {
        store.clear();
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        publishSnapshot();
        LOGGER.debug("Cache cleared");
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Discards every value this cache resolved, once the scenario it was created for has finished
     * running. Called by the caller of a finished scenario (not by {@link #resolve} or {@link
     * #extractFromResponse} themselves), so that a value extracted by one scenario under a generic
     * alias name (e.g. {@code id}, {@code name}) can never be resolved into a later, unrelated
     * scenario that happens to declare the same alias name for a different object - which would
     * otherwise let that later scenario silently act on the wrong object and confirm a
     * vulnerability that isn't actually there.
     *
     * <p>Unlike {@link #clear()}, this does not notify the observer: the live monitor keeps showing
     * the scenario's last cache snapshot (useful while reviewing the scan) instead of it being
     * blanked out the moment the scenario ends.
     */
    public void clearAfterSequence() {
        store.clear();
        pendingMappings.clear();
        LOGGER.debug("Cache cleared after scenario finished running");
    }

<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private void publishSnapshot() {
        if (observer != null) {
            try {
                observer.accept(Map.copyOf(store));
            } catch (RuntimeException e) {
                LOGGER.debug("Cache observer update failed: {}", e.getMessage());
            }
        }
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
=======
=======
        LOGGER.debug("Cache cleared");
    }

>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    @Override
    public String toString() {
        return "RequestCache{" + store + "}";
    }
}
