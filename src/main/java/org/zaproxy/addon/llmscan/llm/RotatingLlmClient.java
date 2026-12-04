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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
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
        this.successfulCalls = new AtomicIntegerArray(usable.size());
        this.failedCalls = new AtomicIntegerArray(usable.size());
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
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
        // Calls are assigned sequentially to indices 0..N-1, including failed requests.
        int calls = totalCalls.get();
        return calls / configs.size() + (index < calls % configs.size() ? 1 : 0);
    }

=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
    /** Index 0-based của API vừa dùng gần nhất, -1 nếu chưa gọi lần nào. */
    public int getLastUsedIndex() {
        return lastUsedIndex;
    }

    @Override
    public String complete(LlmRequest request) throws LlmException {
        int idx = Math.floorMod(cursor.getAndIncrement(), configs.size());
        lastUsedIndex = idx;
        totalCalls.incrementAndGet();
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
            String response = delegate.complete(routed);
            successfulCalls.incrementAndGet(idx);
            return response;
        } catch (LlmException e) {
            failedCalls.incrementAndGet(idx);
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
        }
    }
}
