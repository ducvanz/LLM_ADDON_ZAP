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
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A temporary in-memory cache that stores key-value pairs extracted from HTTP responses during
 * sequential request execution.
 *
 * <p>After each request is executed, its JSON response body is parsed and selected fields are
 * stored in the cache. Each request defines in its {@code extract} map which response fields to
 * capture and under what alias names to store them. The extract map uses the cache alias name as
 * key and the JSON field path as value - the field path supports both simple top-level field names
 * (e.g. {@code "token"}) and dot-path notation for nested fields (e.g. {@code "data.token"}). Only
 * fields explicitly listed in the {@code extract} map are cached - nothing is auto-extracted.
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
    private final ObjectMapper mapper = new ObjectMapper();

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
            if (oldValue != null) {
                LOGGER.debug("Cache updated: {} = {} (was {})", key, value, oldValue);
            } else {
                LOGGER.debug("Cache stored: {} = {}", key, value);
            }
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
        } catch (Exception e) {
            LOGGER.debug("Could not parse response for cache extraction: {}", e.getMessage());
        }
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
        String[] parts = path.split("\\.");
        JsonNode current = root;
        for (String part : parts) {
            if (current == null || current.isMissingNode() || !current.isObject()) {
                return null;
            }
            current = current.get(part);
        }
        return current;
    }

    /** Returns the number of entries currently in the cache. */
    public int size() {
        return store.size();
    }

    /** Returns an unmodifiable view of all cached key-value pairs. */
    public Map<String, String> entries() {
        return Map.copyOf(store);
    }

    /** Clears all entries from the cache. */
    public void clear() {
        store.clear();
        LOGGER.debug("Cache cleared");
    }

    @Override
    public String toString() {
        return "RequestCache{" + store + "}";
    }
}
