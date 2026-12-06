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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Plans deterministic Mass Assignment probes straight from the spec, independent of the LLM: a
 * privileged-looking property that the API returns in some response but that a write endpoint does
 * not document (for example {@code admin} returned by a profile endpoint but absent from the
 * sign-up body) is injected into that write, then read back from an endpoint that returns it. The
 * probes carry no {@code match}; {@code EchoCheck} confirms them from the live responses.
 *
 * <p>Pure logic, no ZAP dependency; works for any spec that documents response fields.
 */
public final class MassAssignmentPlanner {

    /** Alias for the token of a user created by a probe itself (sign-up then login). */
    public static final String PROBE_TOKEN_ALIAS = "probe_token";

    private static final Pattern PARAM = Pattern.compile("\\{([^/}]+)\\}");
    private static final Pattern ENUM = Pattern.compile("enum:([^\\]]+)");
    private static final Pattern PRIVILEGED_ENUM =
            Pattern.compile("(?i)admin|super|root|owner|approved|active|enabled|elevated|true");
    private static final Pattern CREATES_USER =
            Pattern.compile("(?i)(register|signup|sign-up|sign_up|users?|accounts?|members?)");
    private static final Pattern PRIVILEGE =
            Pattern.compile("(?i).*(admin|role|permission|privilege|superuser|staff|scope).*");
    private static final Pattern FLAG =
            Pattern.compile(
                    "(is|has|can)([_-][A-Za-z0-9_]+|[A-Z][A-Za-z0-9]*)"
                            + "|(?i:.*(verified|approved|active|enabled|banned|premium|vip|trusted).*)");
    private static final Pattern MONEY =
            Pattern.compile(
                    "(?i).*(balance|credit|price|amount|discount|limit|quota|fee|points|salary"
                            + "|cost).*");
    private static final Pattern OWNERSHIP =
            Pattern.compile("(?i).*(owner|tenant|org|account|plan|tier|level|group).*");
    private static final Pattern IGNORED =
            Pattern.compile(
                    "(?i)(message|msg|status|error|errors|data|success|code|detail|details|token"
                            + "|auth_token|access_token|password|secret|help|vulnerable|users?"
                            + "|username|email|name|title)");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private MassAssignmentPlanner() {}

    /** A property worth injecting, with the value to send. */
    record Candidate(String name, Object value, int priority) {}

    /**
     * @param authenticated whether a session token ({@code {{auth_token}}}) is available
     * @param max upper bound on the number of probes returned
     */
    public static List<RequestSequence> plan(
            String extractedApisJson,
            String baseUrl,
            String suffix,
            boolean authenticated,
            int max) {
<<<<<<< HEAD
        return plan(extractedApisJson, baseUrl, suffix, authenticated, max, true);
    }

    /** As above; {@code fillArrays} selects empty or one-element sample arrays in write bodies. */
    public static List<RequestSequence> plan(
            String extractedApisJson,
            String baseUrl,
            String suffix,
            boolean authenticated,
            int max,
            boolean fillArrays) {
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        JsonNode apis;
        try {
            apis = MAPPER.readTree(extractedApisJson);
        } catch (Exception e) {
            return List.of();
        }
        if (apis == null || !apis.isArray() || baseUrl == null || baseUrl.isBlank()) {
            return List.of();
        }
        String base = baseUrl.trim().replaceAll("/+$", "");
        JsonNode login = ProbePlanner.findLogin(apis);

        List<JsonNode> writes = new ArrayList<>();
        for (JsonNode api : apis) {
            if (isWrite(api) && isInjectable(api)) {
                writes.add(api);
            }
        }
        writes.sort(Comparator.comparingInt(w -> createsUser(w) ? 0 : 1));

        List<RequestSequence> sequences = new ArrayList<>();
        int counter = 0;
        for (Task task : tasksRoundRobinByResource(apis, writes)) {
            if (sequences.size() >= max) {
                break;
            }
            RequestSequence sequence =
                    build(
                            apis,
                            task.write(),
                            task.candidate(),
                            login,
                            base,
                            suffix + counter,
<<<<<<< HEAD
                            authenticated,
                            fillArrays);
=======
                            authenticated);
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
            if (sequence != null) {
                counter++;
                sequences.add(sequence);
            }
        }
        return sequences;
    }

    /** One write endpoint paired with one candidate property to inject into it. */
    private record Task(JsonNode write, Candidate candidate) {}

    /**
     * Orders (write, candidate) tasks so every resource is visited once before any resource is
     * visited twice. Without this, a spec with many resources but few writes-per-resource would
     * have its whole probe budget consumed by the first one or two resources encountered, leaving
     * the rest of a large API (dozens or hundreds of operations) completely untested.
     */
    private static List<Task> tasksRoundRobinByResource(JsonNode apis, List<JsonNode> writes) {
        // One privileged-field lookup per resource (not per write): several writes on the same
        // resource (e.g. POST and PUT /users) would otherwise rescan every operation each time.
        Map<String, Map<String, Candidate>> outputsByResource = new LinkedHashMap<>();
        Map<String, java.util.ArrayDeque<Task>> queuesByResource = new LinkedHashMap<>();
        for (JsonNode write : writes) {
            String resource = resourceKey(path(write));
            Map<String, Candidate> outputs =
                    outputsByResource.computeIfAbsent(resource, r -> privilegedOutputs(apis, r));
            java.util.ArrayDeque<Task> queue =
                    queuesByResource.computeIfAbsent(resource, r -> new java.util.ArrayDeque<>());
            for (Candidate candidate : candidatesFor(write, outputs)) {
                queue.add(new Task(write, candidate));
            }
        }

        List<Task> ordered = new ArrayList<>();
        boolean progress = true;
        while (progress) {
            progress = false;
            for (java.util.ArrayDeque<Task> queue : queuesByResource.values()) {
                Task next = queue.poll();
                if (next != null) {
                    ordered.add(next);
                    progress = true;
                }
            }
        }
        return ordered;
    }

    // ------------------------------------------------------------------

    private static RequestSequence build(
            JsonNode apis,
            JsonNode write,
            Candidate candidate,
            JsonNode login,
            String base,
            String suffix,
<<<<<<< HEAD
            boolean authenticated,
            boolean fillArrays) {
=======
            boolean authenticated) {
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        boolean createsUser = createsUser(write) && login != null;
        boolean needsToken = write.has("auth") && write.get("auth").size() > 0;
        if (needsToken && !authenticated) {
            return null;
        }
<<<<<<< HEAD
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix, fillArrays);
=======
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix);
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        body.put(candidate.name(), candidate.value());
        String writeUrl = resolve(base, path(write), body, createsUser, authenticated);
        if (writeUrl == null) {
            return null;
        }
        String readerToken = createsUser ? PROBE_TOKEN_ALIAS : ProbePlanner.TOKEN_ALIAS;
        List<HttpRequestSpec> readers =
                readers(apis, write, candidate.name(), base, body, createsUser, authenticated);
        if (readers.isEmpty()) {
            return null;
        }

        RequestSequence sequence = new RequestSequence();
        sequence.setName("det-overpost-" + candidate.name() + "-" + suffix);
        List<HttpRequestSpec> steps = sequence.getRequests();
        steps.add(
                ProbePlanner.request(
                        method(write),
                        writeUrl,
                        json(body),
                        needsToken,
                        null,
                        "mass-assignment probe: " + candidate.name()));
        if (createsUser) {
            steps.add(ProbePlanner.loginRequest(login, base, body, suffix, PROBE_TOKEN_ALIAS));
        }
        for (HttpRequestSpec reader : readers) {
            if (reader.getHeaders().containsKey("Authorization")) {
                reader.getHeaders().put("Authorization", "Bearer {{" + readerToken + "}}");
            }
            steps.add(reader);
        }
        return sequence;
    }

    /** GET operations that return {@code property} and whose path parameters can be filled. */
    private static List<HttpRequestSpec> readers(
            JsonNode apis,
            JsonNode write,
            String property,
            String base,
            Map<String, Object> body,
            boolean createsUser,
            boolean authenticated) {
        String resource = resourceKey(path(write));
        List<JsonNode> matches = new ArrayList<>();
        for (JsonNode api : apis) {
            if ("GET".equals(method(api))
                    && resourceKey(path(api)).equals(resource)
                    && returns(api, property)) {
                matches.add(api);
            }
        }
        matches.sort(Comparator.comparingInt(a -> a.path("params").size()));
        List<HttpRequestSpec> readers = new ArrayList<>();
        for (JsonNode reader : matches) {
            boolean readerNeedsToken = reader.has("auth") && reader.get("auth").size() > 0;
            if (readerNeedsToken && !authenticated && !createsUser) {
                continue;
            }
            String url = resolve(base, path(reader), body, createsUser, authenticated);
            if (url != null && readers.size() < 2) {
                readers.add(
                        ProbePlanner.request(
                                "GET", url, null, readerNeedsToken, null, "read-back"));
            }
        }
        return readers;
    }

    /**
     * Fills path parameters from the values the probe itself sent (a parameter named like a body
     * field), or with the session user for user-like parameters; null when one cannot be filled.
     */
    private static String resolve(
            String base,
            String template,
            Map<String, Object> body,
            boolean createsUser,
            boolean authenticated) {
        Matcher matcher = PARAM.matcher(template);
        StringBuilder url = new StringBuilder(base);
        int last = 0;
        while (matcher.find()) {
            String name = matcher.group(1);
            Object value = lookup(body, name);
            if (value == null && name.toLowerCase(Locale.ROOT).contains("user")) {
                value = createsUser ? lookup(body, "username") : "{{test_username}}";
                if (!createsUser && !authenticated) {
                    return null;
                }
            }
            if (value == null) {
                return null;
            }
            url.append(template, last, matcher.start()).append(value);
            last = matcher.end();
        }
        return url.append(template.substring(last)).toString();
    }

    private static Object lookup(Map<String, Object> body, String name) {
        for (Map.Entry<String, Object> entry : body.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private static boolean returns(JsonNode api, String property) {
        for (JsonNode response : api.path("responseBody")) {
            for (JsonNode field : response.path("fields")) {
                if (lastSegment(field.path("path").asText()).equalsIgnoreCase(property)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Candidate privileged fields for a write: taken only from responses of the SAME resource (the
     * write's own path, ignoring path parameters), excluding the fields the write already
     * documents. Scoping by resource avoids nonsensical cross-resource probes (e.g. a book field on
     * a user).
     */
    private static List<Candidate> candidatesFor(JsonNode write, Map<String, Candidate> outputs) {
        List<String> documented = new ArrayList<>();
        for (JsonNode field : write.path("requestBody").path("fields")) {
            documented.add(lastSegment(field.path("path").asText()).toLowerCase(Locale.ROOT));
        }
        return outputs.values().stream()
                .filter(c -> !documented.contains(c.name().toLowerCase(Locale.ROOT)))
                .sorted(Comparator.comparingInt(Candidate::priority))
                .limit(4)
                .toList();
    }

    /**
     * Resource key of a path: its first meaningful segment, skipping path parameters and common
     * prefixes (api, rest, public, internal, version tags). So {@code /users}, {@code /users/{id}}
     * and {@code /users/v1/register} all map to {@code users}, while {@code /books} maps to {@code
     * books}. This keeps a write's candidates and read-backs within the same resource family
     * without being so strict that related endpoints under different sub-paths are missed.
     */
    static String resourceKey(String path) {
        if (path == null) {
            return "";
        }
        for (String segment : path.split("/")) {
            if (segment.isEmpty() || segment.startsWith("{")) {
                continue;
            }
            String lower = segment.toLowerCase(Locale.ROOT);
            if (lower.equals("api")
                    || lower.equals("rest")
                    || lower.equals("public")
                    || lower.equals("internal")
                    || lower.matches("v\\d+(\\.\\d+)?")) {
                continue;
            }
            return lower;
        }
        return path;
    }

    /** Privileged-looking properties returned by responses of the given resource, by lower name. */
    private static Map<String, Candidate> privilegedOutputs(JsonNode apis, String resource) {
        Map<String, Candidate> outputs = new LinkedHashMap<>();
        for (JsonNode api : apis) {
            if (!resourceKey(path(api)).equals(resource)) {
                continue;
            }
            for (JsonNode response : api.path("responseBody")) {
                for (JsonNode field : response.path("fields")) {
                    String name = lastSegment(field.path("path").asText());
                    String key = name.toLowerCase(Locale.ROOT);
                    // Keep original case for enum values (e.g. ROLE_ADMIN); lower-case only for the
                    // type-prefix checks inside priority()/value().
                    String type = field.path("type").asText("");
                    int priority = priority(name, type.toLowerCase(Locale.ROOT));
                    if (!name.isEmpty()
                            && !IGNORED.matcher(name).matches()
                            && priority < 9
                            && !outputs.containsKey(key)) {
                        outputs.put(key, new Candidate(name, value(name, type), priority));
                    }
                }
            }
        }
        return outputs;
    }

    static int priority(String name, String type) {
        if (PRIVILEGE.matcher(name).matches()) return 0;
        if (type.startsWith("boolean") || FLAG.matcher(name).matches()) return 1;
        if (MONEY.matcher(name).matches()) return 2;
        if (OWNERSHIP.matcher(name).matches()) return 3;
        return 9;
    }

    private static Object value(String name, String type) {
        // Honour a declared enum: pick the most privileged-looking allowed value (e.g. ROLE_ADMIN)
        // so the server accepts and persists it, otherwise fall back to the last listed value.
        Matcher enumMatcher = ENUM.matcher(type);
        if (enumMatcher.find()) {
            String[] values = enumMatcher.group(1).split(",");
            for (String value : values) {
                if (PRIVILEGED_ENUM.matcher(value.strip()).find()) {
                    return value.strip();
                }
            }
            return values[values.length - 1].strip();
        }
        if (type.startsWith("boolean") || FLAG.matcher(name).matches()) {
            return true;
        }
        if (type.startsWith("integer")
                || type.startsWith("number")
                || MONEY.matcher(name).matches()) {
            return 987654;
        }
        return PRIVILEGE.matcher(name).matches()
                ? "admin"
                : "llmscan-" + name.toLowerCase(Locale.ROOT);
    }

    private static boolean isWrite(JsonNode api) {
        String method = method(api);
        return "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
    }

    /** A JSON-object body that is not a login or password operation. */
    private static boolean isInjectable(JsonNode api) {
        if (api.path("requestBody").path("fields").isEmpty()) {
            return false;
        }
        String path = path(api).toLowerCase(Locale.ROOT);
        return !(ProbePlanner.isAuthPath(path) || path.contains("password"));
    }

    private static boolean createsUser(JsonNode api) {
        return "POST".equals(method(api))
                && CREATES_USER.matcher(path(api)).find()
                && !PARAM.matcher(path(api)).find()
                && hasField(api, "pass")
                && !ProbePlanner.isAuthPath(path(api));
    }

    private static boolean hasField(JsonNode api, String part) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            if (field.path("path").asText().toLowerCase(Locale.ROOT).contains(part)) {
                return true;
            }
        }
        return false;
    }

    private static String method(JsonNode api) {
        return api.path("method").asText().toUpperCase(Locale.ROOT);
    }

    private static String path(JsonNode api) {
        return api.path("path").asText();
    }

    private static String lastSegment(String path) {
        String p = path.replaceAll("\\[.*?\\]", "");
        return p.substring(p.lastIndexOf('.') + 1);
    }

    private static String json(Map<String, Object> body) {
        try {
            return MAPPER.writeValueAsString(body);
        } catch (Exception e) {
            return "{}";
        }
    }
}
