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
package org.zaproxy.addon.llmscan.llm;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
<<<<<<< HEAD
import java.util.concurrent.atomic.AtomicIntegerArray;
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * LlmClient xoay vòng (round-robin) qua N API do người dùng nhập.
 *
 * <p>Mỗi lần {@link #complete(LlmRequest)} được gọi, client chọn API kế tiếp theo thứ tự vòng tròn
 * (0 -&gt; 1 -&gt; ... -&gt; N-1 -&gt; 0 ...) để luân phiên gọi, tránh rate-limit khi chỉ dồn vào 1
 * key. Endpoint/model/key trong {@link LlmRequest} truyền vào sẽ bị thay bằng credentials của API
 * được chọn; system/user prompt, temperature, timeout... được giữ nguyên.
 *
 * <p>Thread-safe nhờ {@link AtomicInteger}.
 */
public final class RotatingLlmClient implements LlmClient {

    private static final Logger LOGGER = LogManager.getLogger(RotatingLlmClient.class);

    private final List<LlmApiConfig> configs;
    private final AtomicInteger cursor = new AtomicInteger(0);
    private final AtomicInteger totalCalls = new AtomicInteger(0);
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
<<<<<<< HEAD
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private volatile int lastUsedIndex = -1;
    private final LlmClient delegate;

    public RotatingLlmClient(List<LlmApiConfig> configs) {
        this(configs, new OpenAiCompatibleClient());
    }

    public RotatingLlmClient(List<LlmApiConfig> configs, LlmClient delegate) {
        if (configs == null || configs.isEmpty()) {
            throw new IllegalArgumentException("RotatingLlmClient cần ít nhất 1 API config.");
        }
        List<LlmApiConfig> usable = new ArrayList<>();
        for (LlmApiConfig c : configs) {
            if (c != null && c.isComplete()) {
                usable.add(c.copy());
            }
        }
        if (usable.isEmpty()) {
            throw new IllegalArgumentException(
                    "Không có API config nào complete (endpoint/model/key).");
        }
        this.configs = List.copyOf(usable);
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
        this.successfulCalls = new AtomicIntegerArray(usable.size());
        this.failedCalls = new AtomicIntegerArray(usable.size());
        this.attempts = new AtomicIntegerArray(usable.size());
        this.blockedUntil = new long[usable.size()];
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
<<<<<<< HEAD
        this.successfulCalls = new AtomicIntegerArray(usable.size());
        this.failedCalls = new AtomicIntegerArray(usable.size());
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        this.delegate = delegate == null ? new OpenAiCompatibleClient() : delegate;
    }

    /** API sẽ được dùng cho lần gọi kế tiếp (không tiến con trỏ). */
    public LlmApiConfig peekNext() {
        int idx = Math.floorMod(cursor.get(), configs.size());
        return configs.get(idx).copy();
    }

    /** Chỉ số vòng hiện tại (để log/debug). */
    public int size() {
        return configs.size();
    }

    /** Tổng số lần đã gọi qua client xoay vòng (gồm cả lần 1 sinh kịch bản + các lần verify). */
    public int getTotalCalls() {
        return totalCalls.get();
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
    /** Per-entry attempt/result counts, suitable for scan summary logging. */
    public List<String> getCallStats() {
        List<String> stats = new ArrayList<>();
        for (int i = 0; i < configs.size(); i++) {
            int attempts = countAttemptsFor(i);
            LlmApiConfig c = configs.get(i);
            stats.add(
                    "API "
                            + (i + 1)
                            + " ("
                            + c.getEndpoint()
                            + ", "
                            + c.getModel()
                            + "): attempts="
                            + attempts
                            + ", success="
                            + successfulCalls.get(i)
                            + ", failed="
                            + failedCalls.get(i));
        }
        return stats;
    }

    private int countAttemptsFor(int index) {
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
<<<<<<< HEAD
        return attempts.get(index);
    }

=======
        // Calls are assigned sequentially to indices 0..N-1, including failed requests.
        int calls = totalCalls.get();
        return calls / configs.size() + (index < calls % configs.size() ? 1 : 0);
    }

=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Index 0-based của API vừa dùng gần nhất, -1 nếu chưa gọi lần nào. */
    public int getLastUsedIndex() {
        return lastUsedIndex;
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
    /** Longest single wait for a rate-limited API; longer hints (e.g. daily quota) fail fast. */
    static final long MAX_WAIT_MILLIS = 60_000;

    /** Attempts per configured API before giving up on a request. */
    private static final int ATTEMPTS_PER_API = 3;

    private final long[] blockedUntil;
    private final AtomicIntegerArray attempts;
    private volatile Sleeper sleeper = Thread::sleep;

    /** Random pause of 1-2s between consecutive LLM calls to stay under provider rate limits. */
<<<<<<< HEAD
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;
=======
<<<<<<< HEAD
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;
=======
<<<<<<< HEAD
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;
=======
<<<<<<< HEAD
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;
=======
<<<<<<< HEAD
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;
=======
    private volatile long minGapMillis = 1_000;

    private volatile long maxGapMillis = 2_000;
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    private volatile long lastCallStart;

    /** Sets the pacing range; {@code 0, 0} disables it (used by tests). */
    void setPacing(long minMillis, long maxMillis) {
        this.minGapMillis = minMillis;
        this.maxGapMillis = Math.max(minMillis, maxMillis);
    }

    private void pace() {
        if (maxGapMillis <= 0 || lastCallStart == 0) {
            return;
        }
        long gap =
                minGapMillis
                        + (maxGapMillis > minGapMillis
                                ? java.util.concurrent.ThreadLocalRandom.current()
                                        .nextLong(maxGapMillis - minGapMillis + 1)
                                : 0);
        long wait = lastCallStart + gap - System.currentTimeMillis();
        if (wait > 0) {
            try {
                sleeper.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Sleep hook so tests do not really wait. */
    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    void setSleeper(Sleeper sleeper) {
        this.sleeper = sleeper;
    }

    @Override
    public String complete(LlmRequest request) throws LlmException {
        int maxAttempts = configs.size() * ATTEMPTS_PER_API;
        LlmException last = null;
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            int idx = pickApi();
            long wait = waitFor(idx);
            if (wait > 0) {
                if (wait > MAX_WAIT_MILLIS) {
                    break;
                }
                LOGGER.info("All LLM APIs rate limited; waiting {} ms", wait);
                try {
                    sleeper.sleep(wait);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            try {
                return callApi(idx, request);
            } catch (LlmException e) {
                last = e;
                if (!e.isRetryable()) {
                    throw e;
                }
                long hint = e.getRetryAfterMillis();
                // Small safety margin so the retry lands after the window reopens.
                blockedUntil[idx] =
                        System.currentTimeMillis()
                                + (hint >= 0 ? hint + 500 : 2_000L * (attempt + 1));
            }
        }
        throw last != null ? last : new LlmException("LLM call not attempted");
    }

    /** Next API in round-robin order, preferring one that is not currently rate limited. */
    private int pickApi() {
        long now = System.currentTimeMillis();
        int start = Math.floorMod(cursor.getAndIncrement(), configs.size());
        for (int i = 0; i < configs.size(); i++) {
            int idx = (start + i) % configs.size();
            if (blockedUntil[idx] <= now) {
                return idx;
            }
        }
        // All blocked: take the one that frees up first.
        int best = start;
        for (int i = 0; i < configs.size(); i++) {
            if (blockedUntil[i] < blockedUntil[best]) {
                best = i;
            }
        }
        return best;
    }

    private long waitFor(int idx) {
        return blockedUntil[idx] - System.currentTimeMillis();
    }

    private String callApi(int idx, LlmRequest request) throws LlmException {
        pace();
        lastCallStart = System.currentTimeMillis();
        lastUsedIndex = idx;
        totalCalls.incrementAndGet();
        attempts.incrementAndGet(idx);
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
    @Override
    public String complete(LlmRequest request) throws LlmException {
        int idx = Math.floorMod(cursor.getAndIncrement(), configs.size());
        lastUsedIndex = idx;
        totalCalls.incrementAndGet();
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        LlmApiConfig chosen = configs.get(idx);
        LOGGER.info(
                "LLM round-robin: dùng API {}/{} (endpoint={}, model={})",
                idx + 1,
                configs.size(),
                chosen.getEndpoint(),
                chosen.getModel());
        LlmRequest routed =
                LlmRequest.builder()
                        .endpoint(chosen.getEndpoint())
                        .apiKey(chosen.getApiKey())
                        .model(chosen.getModel())
                        .systemPrompt(request.getSystemPrompt())
                        .userPrompt(request.getUserPrompt())
                        .temperature(request.getTemperature())
                        .timeoutSeconds(request.getTimeoutSeconds())
                        .maxOutputTokens(request.getMaxOutputTokens())
                        .build();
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
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String response = delegate.complete(routed);
            successfulCalls.incrementAndGet(idx);
            return response;
        } catch (LlmException e) {
            failedCalls.incrementAndGet(idx);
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
            // Gắn thông tin API đã dùng để dễ trace trong Output tab.
            LlmException tagged =
                    new LlmException(
                            "[API "
                                    + (idx + 1)
                                    + "/"
                                    + configs.size()
                                    + " model="
                                    + chosen.getModel()
                                    + "] "
                                    + e.getMessage(),
                            e.getStatusCode(),
                            e.getRetryAfterMillis());
            tagged.initCause(e);
            throw tagged;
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
=======
            return delegate.complete(routed);
        } catch (LlmException e) {
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
            // Gắn thông tin API đã dùng để dễ trace trong Output tab.
            throw new LlmException(
                    "[API "
                            + (idx + 1)
                            + "/"
                            + configs.size()
                            + " model="
                            + chosen.getModel()
                            + "] "
                            + e.getMessage(),
                    e);
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        }
    }
}
