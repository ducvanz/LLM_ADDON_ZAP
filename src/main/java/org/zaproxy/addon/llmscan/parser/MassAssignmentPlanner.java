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
<<<<<<< HEAD
import java.nio.charset.StandardCharsets;
=======
<<<<<<< HEAD
import java.nio.charset.StandardCharsets;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
<<<<<<< HEAD
import java.util.UUID;
=======
<<<<<<< HEAD
import java.util.UUID;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    /** Per-scenario unique token resolved at run time (see ScanKnowledge.newRunId). */
    private static final String UNIQUE = "{{run_id}}";

    private static final Pattern CREATES_USER =
            Pattern.compile("(?i)(register|signup|sign-up|sign_up|users?|accounts?|members?)");
<<<<<<< HEAD
=======
=======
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
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final Pattern IGNORED =
            Pattern.compile(
                    "(?i)(message|msg|status|error|errors|data|success|code|detail|details|token"
                            + "|auth_token|access_token|password|secret|help|vulnerable|users?"
                            + "|username|email|name|title)");

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final int MAX_CANDIDATES_PER_WRITE = 6;
    private static final int OPEN_ENDED_TASKS_PER_PASS = 3;
    private static final int MAX_READERS_PER_PROBE = 8;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * Sentinel {@link Candidate#name()} that routes {@link #build} to {@link #buildIdCollision}.
     */
    private static final String ID_COLLISION = "__id_collision__";

    private static final Pattern MARKER_EXCLUDE =
            Pattern.compile("(?i)id|.*password.*|.*token.*|email|.*secret.*");

<<<<<<< HEAD
=======
=======
    private static final ObjectMapper MAPPER = new ObjectMapper();

>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
                            authenticated,
                            fillArrays);
=======
<<<<<<< HEAD
                            authenticated,
                            fillArrays);
=======
                            authenticated);
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // A resource whose write schema structurally accepts arbitrary extra fields
        // (additionalProperties:true - e.g. Pydantic's extra="allow") is visited first, so it is
        // never skipped just because many other resources happen to come before it in a large spec
        // and the probe budget runs out first, AND gets more than the usual one task per pass
        // below: that structural signal already marks it as unusually likely to be vulnerable, so
        // more of a tight budget is worth spending there instead of spreading paper-thin across
        // every resource equally.
        java.util.Set<String> openEndedResources = new java.util.HashSet<>();
        List<JsonNode> orderedWrites = new ArrayList<>(writes);
        orderedWrites.sort(Comparator.comparing(w -> isOpenEnded(w) ? 0 : 1));
        for (JsonNode write : orderedWrites) {
            String resource = resourceKey(path(write));
            if (isOpenEnded(write)) {
                openEndedResources.add(resource);
            }
<<<<<<< HEAD
=======
=======
        for (JsonNode write : writes) {
            String resource = resourceKey(path(write));
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            Map<String, Candidate> outputs =
                    outputsByResource.computeIfAbsent(resource, r -> privilegedOutputs(apis, r));
            java.util.ArrayDeque<Task> queue =
                    queuesByResource.computeIfAbsent(resource, r -> new java.util.ArrayDeque<>());
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            // A write whose OWN schema lets the client set "id" gets an id-collision probe first:
            // reusing an existing record's id on a second, independent write is the strongest,
            // most dataset-independent proof of a missing ownership/uniqueness check there is -
            // stronger than "was this one property merely echoed", which a free-form endpoint can
            // satisfy for any name. Ahead of the ordinary candidates (priority -1, lower runs
            // first) since it is worth testing even when the budget is tight.
            if (!createsUser(write) && declaresClientId(write) && firstMarkerField(write) != null) {
                queue.add(new Task(write, new Candidate(ID_COLLISION, null, -1)));
            }
<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            for (Candidate candidate : candidatesFor(write, outputs)) {
                queue.add(new Task(write, candidate));
            }
        }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // Every ordinary resource is visited once per pass; an open-ended one gets up to
        // OPEN_ENDED_TASKS_PER_PASS, since it is already structurally the most likely to be
        // vulnerable. Within a visit the task whose category has been used the least so far wins,
        // so one category (typically privilege flags, which most resources expose) cannot take
        // the whole probe budget.
        List<Task> ordered = new ArrayList<>();
        Map<Integer, Integer> used = new java.util.HashMap<>();
        boolean progress = true;
        while (progress) {
            progress = false;
            for (Map.Entry<String, java.util.ArrayDeque<Task>> entry :
                    queuesByResource.entrySet()) {
                java.util.ArrayDeque<Task> queue = entry.getValue();
                int take =
                        openEndedResources.contains(entry.getKey()) ? OPEN_ENDED_TASKS_PER_PASS : 1;
                for (int i = 0; i < take; i++) {
                    Task next = pollLeastUsed(queue, used);
                    if (next == null) {
                        break;
                    }
<<<<<<< HEAD
=======
=======
        List<Task> ordered = new ArrayList<>();
        boolean progress = true;
        while (progress) {
            progress = false;
            for (java.util.ArrayDeque<Task> queue : queuesByResource.values()) {
                Task next = queue.poll();
                if (next != null) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                    ordered.add(next);
                    progress = true;
                }
            }
        }
        return ordered;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Removes and returns the task whose priority tier has been dispatched the fewest times. */
    private static Task pollLeastUsed(
            java.util.ArrayDeque<Task> queue, Map<Integer, Integer> used) {
        Task next =
                queue.stream()
                        .min(
                                Comparator.comparingInt(
                                        t -> used.getOrDefault(t.candidate().priority(), 0)))
                        .orElse(null);
        if (next != null) {
            queue.remove(next);
            used.merge(next.candidate().priority(), 1, Integer::sum);
        }
        return next;
    }

<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    // ------------------------------------------------------------------

    private static RequestSequence build(
            JsonNode apis,
            JsonNode write,
            Candidate candidate,
            JsonNode login,
            String base,
            String suffix,
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            boolean authenticated,
            boolean fillArrays) {
        if (ID_COLLISION.equals(candidate.name())) {
            return buildIdCollision(apis, write, base, suffix, authenticated, fillArrays);
        }
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
            boolean authenticated,
            boolean fillArrays) {
=======
            boolean authenticated) {
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        boolean createsUser = createsUser(write) && login != null;
        boolean needsToken = write.has("auth") && write.get("auth").size() > 0;
        if (needsToken && !authenticated) {
            return null;
        }
<<<<<<< HEAD
        // Names must not repeat across scans: unique constraints (account names, flow names, ...)
        // otherwise reject every later scan of the same app (HTTP 400 "already exists").
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix + UNIQUE, fillArrays);
=======
<<<<<<< HEAD
        // Names must not repeat across scans: unique constraints (account names, flow names, ...)
        // otherwise reject every later scan of the same app (HTTP 400 "already exists").
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix + UNIQUE, fillArrays);
=======
<<<<<<< HEAD
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix, fillArrays);
=======
        Map<String, Object> body = ProbePlanner.sampleBody(write, suffix);
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Whether the write's own schema declares a client-settable, top-level {@code id} field. */
    private static boolean declaresClientId(JsonNode write) {
        for (JsonNode field : write.path("requestBody").path("fields")) {
            String path = field.path("path").asText();
            if (path.equalsIgnoreCase("id") || path.equalsIgnoreCase("uuid")) {
                return true;
            }
        }
        return false;
    }

    /**
     * A plain, free-text string field (not {@code id} itself, a credential, an enum, a uuid or a
     * date) the write's own schema declares, to use as a distinguishing marker between two writes
     * that otherwise share the same client-chosen {@code id} - or {@code null} when none exists and
     * an id-collision probe would have nothing to prove an overwrite with.
     */
    private static String firstMarkerField(JsonNode write) {
        for (JsonNode field : write.path("requestBody").path("fields")) {
            String name = field.path("path").asText();
            if (name.contains(".")
                    || name.endsWith("[]")
                    || MARKER_EXCLUDE.matcher(name).matches()) {
                continue;
            }
            String type = field.path("type").asText("");
            if (type.startsWith("string")
                    && !type.contains("[enum")
                    && !type.contains("uuid")
                    && !type.contains("date")) {
                return name;
            }
        }
        return null;
    }

    /**
     * Two independent writes that both claim the same client-chosen {@code id}, then one read: if
     * the record now shows the SECOND write's marker value, the id was never checked for uniqueness
     * or ownership and the second write silently overwrote whatever the first one created - a
     * stronger, more general Mass Assignment signal than a single write's property merely being
     * echoed, since it also rules out the single-write result being a coincidence or a fresh record
     * that happened to already hold that value. Confirmation reuses {@code EchoCheck}: it is simply
     * the marker property from the SECOND write read back unchanged, which {@code EchoCheck.find}
     * already detects without any change on its side.
     */
    private static RequestSequence buildIdCollision(
            JsonNode apis,
            JsonNode write,
            String base,
            String suffix,
            boolean authenticated,
            boolean fillArrays) {
        boolean needsToken = write.has("auth") && write.get("auth").size() > 0;
        if (needsToken && !authenticated) {
            return null;
        }
        String marker = firstMarkerField(write);
        if (marker == null) {
            return null;
        }
        String sharedId = "llmscan-collide-" + suffix;
        Object idValue = sharedId;
        for (JsonNode field : write.path("requestBody").path("fields")) {
            String type = field.path("type").asText("");
            if (field.path("path").asText().equalsIgnoreCase("id")
                    && (type.startsWith("integer") || type.startsWith("number"))) {
                // A numeric id rejects a string outright (HTTP 400): use a large unused number.
                idValue = 800_000_000L + Math.floorMod(suffix.hashCode(), 1_000_000);
            }
        }
        Map<String, Object> bodyA =
                ProbePlanner.sampleBody(write, suffix + UNIQUE + "a", fillArrays);
        bodyA.put("id", idValue);
        Map<String, Object> bodyB =
                ProbePlanner.sampleBody(write, suffix + UNIQUE + "b", fillArrays);
        bodyB.put("id", idValue);

        String urlA = resolve(base, path(write), bodyA, false, authenticated);
        String urlB = resolve(base, path(write), bodyB, false, authenticated);
        if (urlA == null || urlB == null) {
            return null;
        }
        List<HttpRequestSpec> readers =
                readers(apis, write, "id", base, bodyB, false, authenticated);
        if (readers.isEmpty()) {
            return null;
        }

        RequestSequence sequence = new RequestSequence();
        sequence.setName("det-idcollision-" + marker + "-" + suffix);
        List<HttpRequestSpec> steps = sequence.getRequests();
        steps.add(
                ProbePlanner.request(
                        method(write),
                        urlA,
                        json(bodyA),
                        needsToken,
                        null,
                        "id-collision probe, first write: " + marker));
        steps.add(
                ProbePlanner.request(
                        method(write),
                        urlB,
                        json(bodyB),
                        needsToken,
                        null,
                        "id-collision probe, second write (same id): " + marker));
        steps.addAll(readers);
        return sequence;
    }

<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            // Several candidate readers, not just the first couple: one with the fewest path
            // params is usually the best bet (a plain list/detail endpoint), but there is no way to
            // tell in advance that e.g. an admin-only or per-user-scoped listing will reject the
            // session a probe happens to run as while a sibling listing of the very same resource
            // would not - trying a few more costs little and EchoCheck already scans every read
            // step, so it still finds the one that actually answers 200 for this session.
            if (url != null && readers.size() < MAX_READERS_PER_PROBE) {
<<<<<<< HEAD
=======
=======
            if (url != null && readers.size() < 2) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Map<Integer, java.util.ArrayDeque<Candidate>> byCategory = new java.util.TreeMap<>();
        outputs.values().stream()
                .filter(c -> !documented.contains(c.name().toLowerCase(Locale.ROOT)))
                // Within a category, a field that records WHO owns/performed this record (user_id,
                // author_id, submitted_by...) goes first: overwriting it is identity spoofing, the
                // single strongest Mass Assignment signal, far more telling than a same-tier field
                // that merely references some other resource (model_id, category_id...).
                .sorted(
                        Comparator.comparing(
                                (Candidate c) -> !PropertyCategory.isActorIdentity(c.name())))
                .forEach(
                        c ->
                                byCategory
                                        .computeIfAbsent(
                                                c.priority(), k -> new java.util.ArrayDeque<>())
                                        .add(c));
        // One candidate per category before any category repeats, so privilege flags cannot use up
        // the whole budget while financial values, ownership and identifiers are never probed.
        List<Candidate> chosen = new ArrayList<>();
        while (chosen.size() < MAX_CANDIDATES_PER_WRITE
                && byCategory.values().stream().anyMatch(q -> !q.isEmpty())) {
            for (java.util.ArrayDeque<Candidate> queue : byCategory.values()) {
                if (!queue.isEmpty() && chosen.size() < MAX_CANDIDATES_PER_WRITE) {
                    chosen.add(queue.poll());
                }
            }
        }
        return chosen;
<<<<<<< HEAD
=======
=======
        return outputs.values().stream()
                .filter(c -> !documented.contains(c.name().toLowerCase(Locale.ROOT)))
                .sorted(Comparator.comparingInt(Candidate::priority))
                .limit(4)
                .toList();
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
        return PropertyCategory.of(name, type).priority();
=======
<<<<<<< HEAD
        return PropertyCategory.of(name, type).priority();
=======
        if (PRIVILEGE.matcher(name).matches()) return 0;
        if (type.startsWith("boolean") || FLAG.matcher(name).matches()) return 1;
        if (MONEY.matcher(name).matches()) return 2;
        if (OWNERSHIP.matcher(name).matches()) return 3;
        return 9;
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        PropertyCategory category = PropertyCategory.of(name, type);
        if (type.startsWith("[") || type.startsWith("array")) {
            return List.of(); // a scalar where a list is declared is rejected before it is stored
        }
        if (type.contains("uuid")) {
            return UUID.nameUUIDFromBytes(("llmscan-" + name).getBytes(StandardCharsets.UTF_8))
                    .toString();
        }
        if (type.contains("date")) {
            return "2030-01-01T00:00:00Z";
        }
        if (type.startsWith("boolean") || category == PropertyCategory.STATE) {
<<<<<<< HEAD
=======
=======
        if (type.startsWith("boolean") || FLAG.matcher(name).matches()) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return true;
        }
        if (type.startsWith("integer")
                || type.startsWith("number")
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                || category == PropertyCategory.FINANCIAL) {
            return 987654;
        }
        if (category == PropertyCategory.PRIVILEGE) {
            return "admin";
        }
        // {{run_id}} is resolved per scenario, so a client-chosen identifier is unique each time.
        return category == PropertyCategory.IDENTITY
                ? "llmscan-" + name.toLowerCase(Locale.ROOT) + "-{{run_id}}"
                : "llmscan-" + name.toLowerCase(Locale.ROOT);
    }

    /**
     * The write's body schema declared {@code additionalProperties: true} (Pydantic extra="allow"
     * or an equivalent open-ended JSON Schema object): it structurally accepts field names it never
     * documents, which is itself strong, dataset-independent evidence of Mass Assignment risk.
     */
    static boolean isOpenEnded(JsonNode write) {
        return write.path("requestBody").path("additionalProperties").asBoolean(false);
    }

<<<<<<< HEAD
=======
=======
                || MONEY.matcher(name).matches()) {
            return 987654;
        }
        return PRIVILEGE.matcher(name).matches()
                ? "admin"
                : "llmscan-" + name.toLowerCase(Locale.ROOT);
    }

>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // multipart uploads carry files, not named properties: a JSON probe is rejected outright
        return !(ProbePlanner.isAuthPath(path)
                || path.contains("password")
                || api.path("requestBody").path("mediaType").asText("").contains("multipart"));
<<<<<<< HEAD
=======
=======
        return !(ProbePlanner.isAuthPath(path) || path.contains("password"));
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    private static boolean createsUser(JsonNode api) {
        return "POST".equals(method(api))
                && CREATES_USER.matcher(path(api)).find()
                && !PARAM.matcher(path(api)).find()
                && hasField(api, "pass")
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                && hasExactIdentityField(api)
                && !path(api)
                        .toLowerCase(Locale.ROOT)
                        .matches(
                                ".*(delet|cancel|confirm|reset|password|verify|enable|disable|setting).*")
                && !ProbePlanner.isAuthPath(path(api));
    }

    /** A field that names the account itself (not e.g. {@code new_email} of an existing one). */
    private static boolean hasExactIdentityField(JsonNode api) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            if (field.path("path")
                    .asText()
                    .toLowerCase(Locale.ROOT)
                    .matches("(user_?name|email|login|name)")) {
                return true;
            }
        }
        return false;
    }

<<<<<<< HEAD
=======
=======
                && !ProbePlanner.isAuthPath(path(api));
    }

>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
