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
import com.fasterxml.jackson.databind.node.ArrayNode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Splits extracted OpenAPI operations by tag and repeats login/register operations in every chunk.
 */
public final class ApiTagChunker {
    private static final ObjectMapper MAPPER = new ObjectMapper();
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    // Max INPUT tokens for one generation call. Providers such as the Groq free tier enforce a
    // combined input + reserved-output budget per minute (8000), so input must leave room for
    // ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS or the call fails with HTTP 413. 4800 input + 2500
    // output + margin stays under 8000.
    private static final int MAX_PROMPT_TOKENS = 4800;
    private static final int RESERVED_PROMPT_TOKENS = 2600;
    private static final int MAX_BATCH_CHARS = (MAX_PROMPT_TOKENS - RESERVED_PROMPT_TOKENS) * 4;
<<<<<<< HEAD
=======
=======
    private static final int MAX_PROMPT_TOKENS = 8000;
    private static final int RESERVED_PROMPT_TOKENS = 2600;
    private static final int MAX_BATCH_CHARS =
            (MAX_PROMPT_TOKENS - RESERVED_PROMPT_TOKENS) * 4;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    private static final int MAX_AUTH_MEMO_CHARS = 2400;
    private static final int MAX_BATCH_FACTS_CHARS = 900;
    private static final int MAX_BATCH_MEMO_CHARS = MAX_AUTH_MEMO_CHARS + MAX_BATCH_FACTS_CHARS;

    private ApiTagChunker() {}

    public static Map<String, String> chunk(String extractedApis) {
        try {
            JsonNode root = MAPPER.readTree(extractedApis);
            if (root == null || !root.isArray()) {
                throw new IllegalArgumentException("Extracted API data must be a JSON array.");
            }
            Map<String, List<JsonNode>> groups = new LinkedHashMap<>();
            for (JsonNode api : root) {
                JsonNode tags = api.path("tags");
                if (tags.isArray() && !tags.isEmpty()) {
                    for (JsonNode tag : tags) {
                        groups.computeIfAbsent(tag.asText("untagged"), k -> new ArrayList<>())
                                .add(api);
                    }
                } else {
                    String path = api.path("path").asText("unknown");
                    groups.computeIfAbsent("untagged:" + path, k -> new ArrayList<>()).add(api);
                }
            }
            Map<String, String> chunks = new LinkedHashMap<>();
            for (Map.Entry<String, List<JsonNode>> group : groups.entrySet()) {
                ArrayNode entries = MAPPER.createArrayNode();
                group.getValue().forEach(entries::add);
                chunks.put(group.getKey(), entries.toString());
            }
            // Recon and attack prompts consume these in map order. Put authentication-bearing
            // chunks first so their live observations can inform the rest of the scan.
            Map<String, String> prioritized = new LinkedHashMap<>();
            chunks.entrySet().stream()
<<<<<<< HEAD
                    .sorted(
                            (a, b) ->
                                    Integer.compare(priority(b.getValue()), priority(a.getValue())))
=======
<<<<<<< HEAD
                    .sorted(
                            (a, b) ->
                                    Integer.compare(priority(b.getValue()), priority(a.getValue())))
=======
                    .sorted((a, b) -> Integer.compare(priority(b.getValue()), priority(a.getValue())))
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                    .forEach(entry -> prioritized.put(entry.getKey(), entry.getValue()));
            return prioritized;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException(
                    "Could not group extracted API operations by tag.", e);
        }
    }

    /** Packs operations into bounded, auth-first batches instead of making one call per tag. */
    public static Map<String, String> batch(String extractedApis) {
        try {
            JsonNode root = MAPPER.readTree(extractedApis);
            if (root == null || !root.isArray()) {
                throw new IllegalArgumentException("Extracted API data must be a JSON array.");
            }
            List<JsonNode> authOperations = new ArrayList<>();
            List<JsonNode> otherOperations = new ArrayList<>();
            for (JsonNode operation : root) {
                (isAuth(operation) ? authOperations : otherOperations).add(operation);
            }
            List<JsonNode> operations = new ArrayList<>(authOperations);
            operations.addAll(otherOperations);
            Map<String, String> batches = new LinkedHashMap<>();
            ArrayNode current = MAPPER.createArrayNode();
            java.util.Set<String> tags = new java.util.LinkedHashSet<>();
            int currentChars = 2;
            int number = 1;
            for (JsonNode operation : operations) {
                // Response schemas can dominate prompt size; request fields and auth metadata are
                // more useful for these attack prompts. Keep a compact copy for the LLM only.
                JsonNode compact = operation.deepCopy();
                if (compact.isObject()) {
<<<<<<< HEAD
                    ((com.fasterxml.jackson.databind.node.ObjectNode) compact)
                            .remove("responseBody");
=======
<<<<<<< HEAD
                    ((com.fasterxml.jackson.databind.node.ObjectNode) compact)
                            .remove("responseBody");
=======
                    ((com.fasterxml.jackson.databind.node.ObjectNode) compact).remove("responseBody");
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                }
                String json = compact.toString();
                int batchLimit = Math.max(4000, MAX_BATCH_CHARS - MAX_AUTH_MEMO_CHARS);
                if (current.size() > 0 && currentChars + json.length() + 1 > batchLimit) {
                    putBatch(batches, number++, current, tags);
                    current = MAPPER.createArrayNode();
                    tags = new java.util.LinkedHashSet<>();
                    currentChars = 2;
                }
                if (json.length() + 2 > batchLimit) {
                    compact = compactOperation(compact);
                    json = compact.toString();
                }
                current.add(compact);
                currentChars += json.length() + 1;
                JsonNode operationTags = operation.path("tags");
                if (operationTags.isArray()) {
                    for (JsonNode tag : operationTags) {
                        tags.add(tag.asText());
                    }
                } else {
                    tags.add("untagged");
                }
            }
            if (current.size() > 0) putBatch(batches, number, current, tags);
            return batches;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Could not batch extracted API operations.", e);
        }
    }

    private static JsonNode compactOperation(JsonNode operation) {
        if (!operation.isObject()) return operation;
        com.fasterxml.jackson.databind.node.ObjectNode compact =
                (com.fasterxml.jackson.databind.node.ObjectNode) operation;
        compact.remove("description");
        compact.remove("parameters");
        compact.remove("requestBody");
        if (compact.toString().length() > MAX_BATCH_CHARS) {
            compact.remove("summary");
            compact.remove("operationId");
        }
        return compact;
    }

    private static void putBatch(
            Map<String, String> batches,
            int number,
            ArrayNode operations,
            java.util.Set<String> tags) {
        String label = String.join(",", tags.stream().limit(4).toList());
        if (tags.size() > 4) label += ",…";
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        batches.put(
                "batch-" + String.format(Locale.ROOT, "%03d", number) + " [" + label + "]",
                operations.toString());
    }

    /**
     * Selects only observations that mention paths in this batch; never repeats full scan history.
     */
<<<<<<< HEAD
=======
=======
        batches.put("batch-" + String.format(Locale.ROOT, "%03d", number) + " [" + label + "]", operations.toString());
    }

    /** Selects only observations that mention paths in this batch; never repeats full scan history. */
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    public static String memoForBatch(String memo, String batchJson) {
        if (memo == null || memo.isBlank()) return "No prior observations.";
        try {
            JsonNode operations = MAPPER.readTree(batchJson);
            List<String> paths = new ArrayList<>();
            for (JsonNode operation : operations) {
                String path = operation.path("path").asText();
                if (!path.isBlank()) paths.add(path);
            }
            String authMemo = extractAuthMemo(memo);
            StringBuilder selected = new StringBuilder(authMemo);
            String authState =
                    memo.contains("PRE-AUTHENTICATED SESSION")
                            ? "AUTH STATE: verified session values are seeded into each scenario cache; use {{auth_token}} as a Bearer token."
                            : "AUTH STATE: no verified session is currently seeded; follow the documented auth flow when needed.";
            selected.append("\n").append(authState);
            StringBuilder relevantFacts = new StringBuilder();
            for (String block : memo.split("\\n\\n")) {
<<<<<<< HEAD
                if (block.startsWith("AUTH ENDPOINTS (")
                        || block.startsWith("AUTH ENDPOINTS:")
=======
<<<<<<< HEAD
                if (block.startsWith("AUTH ENDPOINTS (")
                        || block.startsWith("AUTH ENDPOINTS:")
=======
                if (block.startsWith("AUTH ENDPOINTS (") || block.startsWith("AUTH ENDPOINTS:")
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                        || block.contains("PRE-AUTHENTICATED SESSION")) {
                    continue;
                }
                if (paths.stream().anyMatch(block::contains)) {
                    if (relevantFacts.length() > 0) relevantFacts.append("\n\n");
                    relevantFacts.append(block);
                }
            }
            if (relevantFacts.length() > MAX_BATCH_FACTS_CHARS) {
                relevantFacts.setLength(MAX_BATCH_FACTS_CHARS);
            }
            if (relevantFacts.length() > 0) {
                selected.append("\n\n").append(relevantFacts);
            }
            return selected.toString();
        } catch (Exception ignored) {
            return memo.substring(0, Math.min(MAX_BATCH_MEMO_CHARS, memo.length()));
        }
    }

    private static String extractAuthMemo(String memo) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        String marker =
                "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags):";
        int start = memo.indexOf(marker);
        if (start < 0 && memo.startsWith("[")) start = 0;
        if (start < 0)
            return "AUTH FLOW: use only authentication established by live observations.";
        int end = memo.indexOf("\n\n", start);
        String auth = memo.substring(start, end < 0 ? memo.length() : end);
        if (start == 0 && !auth.startsWith(marker)) auth = "AUTH ENDPOINTS: " + auth;
        return auth.length() <= MAX_AUTH_MEMO_CHARS ? auth : auth.substring(0, MAX_AUTH_MEMO_CHARS);
<<<<<<< HEAD
=======
=======
        String marker = "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags):";
        int start = memo.indexOf(marker);
        if (start < 0 && memo.startsWith("[")) start = 0;
        if (start < 0) return "AUTH FLOW: use only authentication established by live observations.";
        int end = memo.indexOf("\n\n", start);
        String auth = memo.substring(start, end < 0 ? memo.length() : end);
        if (start == 0 && !auth.startsWith(marker)) auth = "AUTH ENDPOINTS: " + auth;
        return auth.length() <= MAX_AUTH_MEMO_CHARS
                ? auth
                : auth.substring(0, MAX_AUTH_MEMO_CHARS);
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    }

    /** Omits operations explicitly marked as security-protected until a token is available. */
    public static String filterProtectedOperations(String batchJson, boolean authenticated) {
        if (authenticated) return batchJson;
        try {
            JsonNode root = MAPPER.readTree(batchJson);
            ArrayNode filtered = MAPPER.createArrayNode();
            for (JsonNode operation : root) {
                if (!operation.has("auth") || operation.path("auth").isEmpty()) {
                    filtered.add(operation);
                }
            }
            return filtered.toString();
        } catch (Exception e) {
            return "[]";
        }
    }

    public static String describeAuthApis(String extractedApis) {
        try {
            JsonNode root = MAPPER.readTree(extractedApis);
            if (root == null || !root.isArray()) return "No parsed authentication endpoints.";
            ArrayNode auth = MAPPER.createArrayNode();
            for (JsonNode api : root) if (isAuth(api)) auth.add(compactAuthOperation(api));
            if (auth.isEmpty())
                return "No login/register endpoint found in the OpenAPI operations.";
            String operations = auth.toString();
            if (operations.length() > 1800) {
                operations = operations.substring(0, 1800) + "… [auth operations compacted]";
            }
            return operations
                    + " | AUTH FLOW: register only through a clearly named register/signup operation, then login; extract a returned token and use Authorization: Bearer {{auth_token}}. Reuse a successful seeded session.";
        } catch (Exception e) {
            return "Authentication endpoints could not be parsed from the extracted operations.";
        }
    }

    private static JsonNode compactAuthOperation(JsonNode operation) {
        if (!operation.isObject()) return operation;
        com.fasterxml.jackson.databind.node.ObjectNode compact =
                (com.fasterxml.jackson.databind.node.ObjectNode) operation.deepCopy();
        compact.remove("description");
        compact.remove("responseBody");
        compact.remove("parameters");
        return compact;
    }

    private static boolean isAuth(JsonNode api) {
        String method = api.path("method").asText("").toUpperCase(Locale.ROOT);
        if (!method.equals("GET") && !method.equals("POST") && !method.equals("PUT")) return false;
        String identity =
                (api.path("path").asText("")
                                + " "
                                + api.path("operationId").asText("")
                                + " "
                                + api.path("summary").asText(""))
                        .toLowerCase(Locale.ROOT);
        return identity.matches(
                ".*\\b(login|log-in|signin|sign-in|authenticate|authentication|authorization|authorize|auth|token|oauth|session|refresh|register|signup|sign-up|password-reset|reset-password|forgot-password|verification|verify)\\b.*");
    }

    private static int priority(String json) {
        try {
            JsonNode operations = MAPPER.readTree(json);
            for (JsonNode operation : operations) {
                if (isAuth(operation)) return 1;
            }
        } catch (Exception ignored) {
            // Keep malformed/unrecognized chunks at the end.
        }
        return 0;
    }
}
