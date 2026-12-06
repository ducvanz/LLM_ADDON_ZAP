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
package org.zaproxy.addon.llmscan.confirm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;

/**
 * What the scan has learned about the live API from ordinary (non-attack) requests, as opposed to
 * what the spec claims: which properties ordinary writes send, which declared response fields the
 * server never returns, and which come back null every time. Derived mechanically from responses,
 * so it applies to any API.
 */
public final class ScanKnowledge {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern TEMPLATE_VAR = Pattern.compile("\\{[^/}]+\\}");

    private final String runId =
            Integer.toString(ThreadLocalRandom.current().nextInt(100_000, 999_999));
    private final Set<String> knownGoodWrites = new LinkedHashSet<>();
    private final List<EchoCheck.Step> baselineSteps = new ArrayList<>();
    private JsonNode apis;

    /** Value of the {@code run_id} cache alias: unique per scan, for ids and names. */
    public String getRunId() {
        return runId;
    }

    public void setSpec(String extractedApisJson) {
        try {
            apis = MAPPER.readTree(extractedApisJson);
        } catch (Exception e) {
            apis = null;
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        addDeclaredRequestProperties();
    }

    /**
     * Properties the spec documents in request bodies are ordinary input, so sending them proves
     * nothing. Identifier-like names stay out so a client-chosen id is still tested.
     */
    private void addDeclaredRequestProperties() {
        if (apis == null || !apis.isArray()) {
            return;
        }
        for (JsonNode api : apis) {
            for (JsonNode field : api.path("requestBody").path("fields")) {
                String name = field.path("path").asText().replaceAll("\\[\\]$", "");
                String lower = name.toLowerCase(Locale.ROOT);
                if (!name.isEmpty() && !name.contains(".") && !lower.endsWith("id")) {
                    knownGoodWrites.add(lower);
                }
            }
        }
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    }

    /** Lower-case property names that ordinary successful writes sent. */
    public Set<String> getKnownGoodWrites() {
        return knownGoodWrites;
    }

    /** Records steps of an ordinary (baseline) scenario. */
    public void recordBaseline(List<EchoCheck.Step> steps) {
        for (EchoCheck.Step step : steps) {
            baselineSteps.add(step);
            boolean write =
                    "POST".equals(step.method())
                            || "PUT".equals(step.method())
                            || "PATCH".equals(step.method());
            if (write && step.status() >= 200 && step.status() < 300) {
                JsonNode body = parse(step.body());
                if (body != null && body.isObject()) {
                    body.fieldNames()
                            .forEachRemaining(n -> knownGoodWrites.add(n.toLowerCase(Locale.ROOT)));
                }
            }
        }
    }

    /** Prompt text with the facts above; empty when nothing was learned. */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        List<String> ghosts = declaredButNeverReturned();
        if (!ghosts.isEmpty()) {
            sb.append(
                            "- Declared in the spec response but absent from every live response (may be"
                                    + " empty or not persisted: low-value candidates, give them at most one"
                                    + " scenario and never use them as the only evidence): ")
                    .append(String.join(", ", ghosts))
                    .append('\n');
        }
        Set<String> nulls = alwaysNull();
        if (!nulls.isEmpty()) {
            sb.append(
                            "- Sent with a value in ordinary writes but returned as null/empty in"
                                    + " every live response (write-only or not persisted; reading"
                                    + " them back cannot confirm anything): ")
                    .append(String.join(", ", nulls))
                    .append('\n');
        }
        if (!knownGoodWrites.isEmpty()) {
            sb.append(
                            "- Properties ordinary requests already send successfully (NOT evidence"
                                    + " when injected): ")
                    .append(String.join(", ", knownGoodWrites))
                    .append('\n');
        }
        return sb.length() == 0
                ? ""
                : "LIVE API FACTS (from real responses, not the spec):\n" + sb + "\n";
    }

    // ------------------------------------------------------------------

    private List<String> declaredButNeverReturned() {
        List<String> result = new ArrayList<>();
        if (apis == null || !apis.isArray()) {
            return result;
        }
        for (JsonNode api : apis) {
            String path = api.path("path").asText();
            if (!api.has("responseBody")) {
                continue;
            }
            Set<String> observed = observedKeysFor(api.path("method").asText(), path);
            if (observed == null) {
                continue; // never observed this endpoint: no basis to call anything a ghost
            }
            for (JsonNode response : api.path("responseBody")) {
                for (JsonNode field : response.path("fields")) {
                    String name = lastSegment(field.path("path").asText());
                    if (!name.isEmpty()
                            && !observed.contains(name.toLowerCase(Locale.ROOT))
                            && !result.contains(name)) {
                        result.add(name);
                    }
                }
            }
        }
        return result;
    }

    /** Keys seen in real 200 JSON responses for the endpoint, or null if it was never observed. */
    private Set<String> observedKeysFor(String method, String template) {
        Pattern pattern =
                Pattern.compile(
                        TEMPLATE_VAR
                                .matcher(Pattern.quote(template))
                                .replaceAll("\\\\E[^/]+\\\\Q"));
        Set<String> keys = null;
        for (EchoCheck.Step step : baselineSteps) {
            if (!method.equalsIgnoreCase(step.method()) || step.status() != 200) {
                continue;
            }
            String path;
            try {
                path = URI.create(step.url().replaceAll("[{}]", "")).getPath();
            } catch (Exception e) {
                continue;
            }
            JsonNode body = parse(step.responseBody());
            if (path == null || body == null || !pattern.matcher(path).matches()) {
                continue;
            }
            if (keys == null) {
                keys = new LinkedHashSet<>();
            }
            collectKeys(body, keys, null, 0);
        }
        return keys;
    }

    /** Properties ordinary writes sent with a value that every live response returned empty. */
    private Set<String> alwaysNull() {
        Set<String> sent = new LinkedHashSet<>();
        for (EchoCheck.Step step : baselineSteps) {
            JsonNode body = parse(step.body());
            if (body != null && body.isObject() && step.status() >= 200 && step.status() < 300) {
                body.fieldNames().forEachRemaining(sent::add);
            }
        }
        Map<String, Boolean> sawValue = new LinkedHashMap<>();
        for (EchoCheck.Step step : baselineSteps) {
            if (!"GET".equals(step.method()) || step.status() != 200) {
                continue;
            }
            JsonNode body = parse(step.responseBody());
            if (body != null) {
                Map<String, Boolean> local = new LinkedHashMap<>();
                collectValues(body, local, 0);
                local.forEach((k, v) -> sawValue.merge(k, v, (a, b) -> a || b));
            }
        }
        Set<String> result = new LinkedHashSet<>();
        sawValue.forEach(
                (k, hasValue) -> {
                    if (!hasValue && sent.contains(k)) {
                        result.add(k);
                    }
                });
        return result;
    }

    private static void collectKeys(JsonNode node, Set<String> keys, String unused, int depth) {
        if (depth > 4 || node == null) {
            return;
        }
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                keys.add(name.toLowerCase(Locale.ROOT));
                collectKeys(node.get(name), keys, null, depth + 1);
            }
        } else if (node.isArray()) {
            node.forEach(item -> collectKeys(item, keys, null, depth + 1));
        }
    }

    /** name -> whether any live response gave it a non-null, non-empty value. */
    private static void collectValues(JsonNode node, Map<String, Boolean> out, int depth) {
        if (depth > 4 || node == null) {
            return;
        }
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                JsonNode child = node.get(name);
                if (child.isValueNode()) {
                    boolean has = !child.isNull() && !child.asText().isBlank();
                    out.merge(name, has, (a, b) -> a || b);
                } else {
                    collectValues(child, out, depth + 1);
                }
            }
        } else if (node.isArray()) {
            node.forEach(item -> collectValues(item, out, depth + 1));
        }
    }

    private static String lastSegment(String path) {
        String p = path.replaceAll("\\[.*?\\]", "");
        return p.substring(p.lastIndexOf('.') + 1);
    }

    private static JsonNode parse(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return MAPPER.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }
}
