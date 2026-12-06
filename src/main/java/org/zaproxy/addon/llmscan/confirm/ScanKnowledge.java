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
<<<<<<< HEAD
import java.util.Collection;
=======
<<<<<<< HEAD
import java.util.Collection;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.PropertyCategory;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.PropertyCategory;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

/**
 * What the scan has learned about the live API from ordinary (non-attack) requests, as opposed to
 * what the spec claims: which properties ordinary writes send, which declared response fields the
 * server never returns, and which come back null every time. Derived mechanically from responses,
 * so it applies to any API.
 */
public final class ScanKnowledge {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern TEMPLATE_VAR = Pattern.compile("\\{[^/}]+\\}");

<<<<<<< HEAD
    private final Set<String> usedRunIds = new LinkedHashSet<>();
=======
<<<<<<< HEAD
    private final Set<String> usedRunIds = new LinkedHashSet<>();
=======
    private final String runId =
            Integer.toString(ThreadLocalRandom.current().nextInt(100_000, 999_999));
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private final Set<String> knownGoodWrites = new LinkedHashSet<>();
    private final List<EchoCheck.Step> baselineSteps = new ArrayList<>();
    private JsonNode apis;

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Registration/login requests the live API accepted, as reusable templates (kind+url key). */
    private final Map<String, String> workingAccountSteps = new LinkedHashMap<>();

    /** Short reasons the live API rejected registration/login requests (bounded, deduplicated). */
    private final Set<String> failedAccountSteps = new LinkedHashSet<>();

    /** Accepted registration/login bodies (templates over {{run_id}}), by kind+method+url. */
    private final Map<String, String> acceptedTemplates = new LinkedHashMap<>();

    /** Reads the live API answered 401/403 to an ordinary user: oracles for privilege claims. */
    private final Set<String> deniedReads = new LinkedHashSet<>();

    /** How many injected properties of each category scenarios have already sent. */
    private final Map<PropertyCategory, Integer> probedCategories =
            new java.util.EnumMap<>(PropertyCategory.class);

    /** Write endpoints whose body schema declares {@code additionalProperties: true}. */
    private final List<String> openEndedWrites = new ArrayList<>();

    private static final int MAX_OPEN_ENDED_HINTS = 8;

    private static final int MAX_FAILED_LESSONS = 4;
    private static final int MAX_DENIED_READS = 6;
    private static final Pattern TOKEN_VALUE =
            Pattern.compile("(?i)(\"(?:token|access_token|jwt)\"\\s*:\\s*\")[^\"]{8,}");

    /**
     * A fresh value for the {@code run_id} cache alias, never given out before in this scan. Each
     * scenario gets its own, so accounts and objects it creates cannot collide with the ones of an
     * earlier scenario (or an earlier scan) that used the same names.
     */
    public synchronized String newRunId() {
        String id;
        do {
            id = Integer.toString(ThreadLocalRandom.current().nextInt(100_000, 999_999));
        } while (!usedRunIds.add(id));
        return id;
<<<<<<< HEAD
=======
=======
    /** Value of the {@code run_id} cache alias: unique per scan, for ids and names. */
    public String getRunId() {
        return runId;
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            // additionalProperties:true (Pydantic extra="allow" and equivalents) is a structural
            // mass-assignment signal that holds regardless of which properties a response happens
            // to echo, so it is worth naming explicitly instead of relying on scenarios to stumble
            // onto it - especially on a large spec where the deterministic probe budget and the
            // LLM's batch order may never reach that endpoint otherwise.
            if (api.path("requestBody").path("additionalProperties").asBoolean(false)
                    && openEndedWrites.size() < MAX_OPEN_ENDED_HINTS) {
                String method = api.path("method").asText("");
                String path = api.path("path").asText("");
                if (!method.isEmpty() && !path.isEmpty()) {
                    openEndedWrites.add(method + " " + path);
                }
            }
        }
<<<<<<< HEAD
=======
=======
        }
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Records the outcome of one registration or login request of any scenario so later scenarios
     * (and the LLM, through {@link #describe()}) reuse the shape that worked and avoid the shapes
     * the server rejected.
     *
     * @param kind {@code registration} or {@code login}
     * @param bodyTemplate the request body before placeholders were resolved
     * @param runId the scenario's {@code run_id} value; literal occurrences become {@code
     *     {{run_id}}}, so a template recorded from a resolved body stays unique per scenario
     */
    public synchronized void recordAccountStep(
            String kind,
            String method,
            String url,
            String bodyTemplate,
            int status,
            String responseBody,
            String runId) {
        String template = bodyTemplate == null ? "" : bodyTemplate;
        if (runId != null && !runId.isBlank()) {
            template = template.replace(runId, "{{run_id}}");
        }
        String key = kind + " " + method + " " + url;
        if (status >= 200 && status < 300) {
            acceptedTemplates.putIfAbsent(key, template);
            workingAccountSteps.putIfAbsent(
                    key,
                    kind + ": " + method + " " + url + " body " + template + " -> HTTP " + status);
        } else if (failedAccountSteps.size() < MAX_FAILED_LESSONS) {
            failedAccountSteps.add(
                    kind
                            + ": "
                            + method
                            + " "
                            + url
                            + " body "
                            + template
                            + " -> HTTP "
                            + status
                            + " "
                            + abbreviate(responseBody));
        }
    }

    /**
     * Counts the properties a scenario injected, by category (ordinary account/known-good writes
     * are not injections), so {@link #describe()} can steer the next scenarios to the categories
     * that are still under-probed.
     */
    public synchronized void recordProbedProperties(Collection<String> properties) {
        for (String property : properties) {
            if (knownGoodWrites.contains(property.toLowerCase(Locale.ROOT))) {
                continue;
            }
            PropertyCategory category = PropertyCategory.of(property, "");
            if (category != PropertyCategory.OTHER) {
                probedCategories.merge(category, 1, Integer::sum);
            }
        }
    }

    private String describeCoverage() {
        if (probedCategories.isEmpty()) {
            return "";
        }
        List<String> done = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        for (PropertyCategory category : PropertyCategory.values()) {
            if (category == PropertyCategory.OTHER) {
                continue;
            }
            Integer count = probedCategories.get(category);
            if (count == null) {
                missing.add(category.label());
            } else {
                done.add(category.label() + " x" + count);
            }
        }
        return "- Property categories already injected so far: "
                + String.join(", ", done)
                + (missing.isEmpty()
                        ? ". Spread the next scenarios over the categories with the lowest counts."
                        : ". NOT yet injected (cover these next, with fields evidenced by the spec"
                                + " or responses): "
                                + String.join(", ", missing)
                                + ".")
                + "\n";
    }

    /** The accepted body of an earlier registration/login of this endpoint, or {@code null}. */
    public synchronized String acceptedTemplate(String kind, String method, String url) {
        return acceptedTemplates.get(kind + " " + method + " " + url);
    }

    /** Remembers a GET the server denied (401/403) so it can later serve as a privilege oracle. */
    public synchronized void recordDeniedRead(String url) {
        if (url != null && !url.contains("{{") && deniedReads.size() < MAX_DENIED_READS) {
            deniedReads.add(url);
        }
    }

    /** Up to {@code limit} reads that were denied to an ordinary user, oldest first. */
    public synchronized List<String> deniedReads(int limit) {
        return deniedReads.stream().limit(limit).toList();
    }

    /** A scenario dropped before sending because it could not possibly authenticate. */
    public synchronized void recordScenarioRejected(String scenario, String reason) {
        if (failedAccountSteps.size() < MAX_FAILED_LESSONS) {
            failedAccountSteps.add(
                    "scenario "
                            + scenario
                            + " was not run: "
                            + reason
                            + " - register the user first with the accepted request shape, then log"
                            + " in with exactly those credentials");
        }
    }

    private static String abbreviate(String body) {
        if (body == null) {
            return "";
        }
        String text = TOKEN_VALUE.matcher(body.strip()).replaceAll("$1<redacted>");
        return text.length() <= 200 ? text : text.substring(0, 200) + "...";
    }

    /** Prompt text with the facts above; empty when nothing was learned. */
    public synchronized String describe() {
        StringBuilder sb = new StringBuilder();
        if (!openEndedWrites.isEmpty()) {
            sb.append(
                            "- These write endpoints' schema explicitly allows field names it never"
                                    + " documents (Pydantic extra=\"allow\"/additionalProperties:true)."
                                    + " They accept ANY extra JSON property, so injecting an"
                                    + " identity/ownership field such as user_id/owner_id here is a"
                                    + " high-priority, near-certain Mass Assignment test; give each at"
                                    + " least one scenario: ")
                    .append(String.join(", ", openEndedWrites))
                    .append('\n');
        }
        if (!workingAccountSteps.isEmpty()) {
            sb.append(
                    "- ACCOUNT STEPS THE SERVER ACCEPTED (copy these request shapes exactly for a"
                            + " scenario's own user; only the {{run_id}}-based values vary):\n");
            workingAccountSteps.values().forEach(v -> sb.append("    ").append(v).append('\n'));
        }
        sb.append(describeCoverage());
        if (!failedAccountSteps.isEmpty()) {
            sb.append(
                    "- ACCOUNT STEPS THE SERVER REJECTED (do not repeat these shapes or reuse their"
                            + " values):\n");
            failedAccountSteps.forEach(v -> sb.append("    ").append(v).append('\n'));
        }
<<<<<<< HEAD
=======
=======
    /** Prompt text with the facts above; empty when nothing was learned. */
    public String describe() {
        StringBuilder sb = new StringBuilder();
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
