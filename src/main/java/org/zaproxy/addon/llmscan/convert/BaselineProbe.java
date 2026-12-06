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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Consumer;
import org.zaproxy.addon.llmscan.ScanControl;
import org.zaproxy.addon.llmscan.confirm.ScanKnowledge;
import org.zaproxy.addon.llmscan.parser.ProbePlanner;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

public final class BaselineProbe {

    private final List<String> observations = new ArrayList<>();
    private final Map<String, String> seeded = new LinkedHashMap<>();
    private final Map<String, String> sessionHeaders = new LinkedHashMap<>();
    private boolean usable;
    private final ScanKnowledge knowledge = new ScanKnowledge();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private BaselineProbe() {}

    // Chức năng: Lập và chạy auth probe từ OpenAPI, thu observation và seed token nếu có.
    /** Runs the probe; {@link #isUsable()} is false when the spec has no login/register pair. */
    public static BaselineProbe run(
            String extractedApis,
            String targetUrl,
            int timeoutSeconds,
            Consumer<Map<String, String>> cacheObserver) {
        return run(extractedApis, targetUrl, timeoutSeconds, cacheObserver, null);
    }

    // Chức năng: Lập và chạy auth probe từ OpenAPI, thu observation và seed token nếu có.
    public static BaselineProbe run(
            String extractedApis,
            String targetUrl,
            int timeoutSeconds,
            Consumer<Map<String, String>> cacheObserver,
            ScanControl control) {
        BaselineProbe probe = new BaselineProbe();
        probe.knowledge.setSpec(extractedApis);
        String suffix = Long.toString(ThreadLocalRandom.current().nextLong(100000, 999999));
        ProbePlanner.Plan plan = ProbePlanner.plan(extractedApis, targetUrl, suffix);
        if (plan == null) {
            return probe;
        }
        RequestSequence sequence = plan.getSequence();
        RequestCache cache = new RequestCache(cacheObserver);
        // Lets the recorded recon registration/login be stored as a template with {{run_id}}.
        cache.put("run_id", suffix);
        HistoryImporter.runSequence(
                sequence,
                cache,
                null,
                null,
                null,
                timeoutSeconds,
                probe.observations,
                false,
                probe.knowledge,
                control);

        String token = cache.get(ProbePlanner.TOKEN_ALIAS);
        if (token != null && !token.isBlank()) {
            probe.seeded.put(ProbePlanner.TOKEN_ALIAS, token);
            probe.seeded.putAll(plan.getCredentials());
        }
        probe.usable = !probe.observations.isEmpty();
        return probe;
    }

    // Chức năng: Ghi nhận hoặc nạp dữ liệu cho các bước sau.
    /**
     * Seeds a bearer token supplied by the user (APIs that use a static API key instead of a login
     * endpoint). Marks the scan as authenticated so protected operations are not filtered out, and
     * as usable so the LLM baseline generation (which would otherwise send the whole spec and risk
     * a token-limit error) is skipped.
     */
    public void seedAuthToken(String token) {
        if (token != null && !token.isBlank()) {
            seeded.put(ProbePlanner.TOKEN_ALIAS, token.trim());
            sessionHeaders.put("Authorization", "Bearer " + token.trim());
            usable = true;
        }
    }

    // Chức năng: Ghi nhận hoặc nạp dữ liệu cho các bước sau.
    /**
     * Seeds an arbitrary session header (e.g. {@code x-api-key}) sent on every request. Marks the
     * scan as authenticated so protected operations are not filtered out.
     */
    public void seedSessionHeader(String name, String value) {
        if (name != null && !name.isBlank() && value != null && !value.isBlank()) {
            sessionHeaders.put(name.trim(), value.trim());
            usable = true;
        }
    }

    // Chức năng: Kiểm tra trạng thái Usable.
    /** A probe ran (its observations replace the LLM-generated baseline). */
    public boolean isUsable() {
        return usable;
    }

    // Chức năng: Kiểm tra trạng thái Authenticated.
    public boolean isAuthenticated() {
        return seeded.containsKey(ProbePlanner.TOKEN_ALIAS) || !sessionHeaders.isEmpty();
    }

    // Chức năng: Trả về giá trị Observations.
    public List<String> getObservations() {
        return observations;
    }

    // Chức năng: Tạo cache scenario mới và nạp token, run_id cùng session header đã thu được.
    /** A fresh cache pre-loaded with the session values learned by the probe. */
    public RequestCache newCache(Consumer<Map<String, String>> observer) {
        RequestCache cache = new RequestCache(observer);
        seeded.forEach(cache::put);
        cache.put("run_id", knowledge.newRunId());
        cache.setSessionHeaders(sessionHeaders);
        return cache;
    }

    // Chức năng: Trả về ScanKnowledge chứa hiểu biết tích lũy từ các request.
    /** What the scan learned about the live API from ordinary requests (see ScanKnowledge). */
    public ScanKnowledge knowledge() {
        return knowledge;
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    public String describeKnowledge() {
        return knowledge.describe();
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    /** Text appended to the observations so the LLM knows what is already in the cache. */
    public String describeSeededCache() {
        String runId =
                "UNIQUE VALUE: {{run_id}} is a number unique to each scenario (a new one is"
                        + " drawn for every scenario), already in its cache and constant inside it;"
                        + " build ids, usernames, emails and names from it (for example"
                        + " \"name\": \"x{{run_id}}\", an id of {{run_id}}) so accounts and"
                        + " leftovers of other scenarios or runs cannot collide with or be mistaken"
                        + " for this scenario's.\n\n";
        if (!isAuthenticated()) {
            return runId;
        }
        return "PRE-AUTHENTICATED SESSION (already in every scenario's cache, do NOT register or"
                + " log in again unless you need a second user): {{auth_token}} = bearer token of"
                + " a registered test user (send \"Authorization\": \"Bearer {{auth_token}}\"),"
                + " {{test_username}}, {{test_password}} = that user's credentials.\n\n"
                + runId;
    }
}
