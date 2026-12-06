package org.zaproxy.addon.llmscan.llm;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicIntegerArray;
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
    private final AtomicIntegerArray successfulCalls;
    private final AtomicIntegerArray failedCalls;
    private volatile int lastUsedIndex = -1;
    private final LlmClient delegate;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public RotatingLlmClient(List<LlmApiConfig> configs) {
        this(configs, new OpenAiCompatibleClient());
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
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
        this.successfulCalls = new AtomicIntegerArray(usable.size());
        this.failedCalls = new AtomicIntegerArray(usable.size());
        this.attempts = new AtomicIntegerArray(usable.size());
        this.blockedUntil = new long[usable.size()];
        this.delegate = delegate == null ? new OpenAiCompatibleClient() : delegate;
    }

    // Chức năng: Xử lý bước peekNext trong lớp RotatingLlmClient.
    /** API sẽ được dùng cho lần gọi kế tiếp (không tiến con trỏ). */
    public LlmApiConfig peekNext() {
        int idx = Math.floorMod(cursor.get(), configs.size());
        return configs.get(idx).copy();
    }

    // Chức năng: Xử lý bước size trong lớp RotatingLlmClient.
    /** Chỉ số vòng hiện tại (để log/debug). */
    public int size() {
        return configs.size();
    }

    // Chức năng: Trả về giá trị TotalCalls.
    /** Tổng số lần đã gọi qua client xoay vòng (gồm cả lần 1 sinh kịch bản + các lần verify). */
    public int getTotalCalls() {
        return totalCalls.get();
    }

    // Chức năng: Trả về giá trị CallStats.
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

    // Chức năng: Đếm dữ liệu theo tiêu chí countAttemptsFor.
    private int countAttemptsFor(int index) {
        return attempts.get(index);
    }

    // Chức năng: Trả về giá trị LastUsedIndex.
    /** Index 0-based của API vừa dùng gần nhất, -1 nếu chưa gọi lần nào. */
    public int getLastUsedIndex() {
        return lastUsedIndex;
    }

    /** Longest single wait for a rate-limited API; longer hints (e.g. daily quota) fail fast. */
    static final long MAX_WAIT_MILLIS = 60_000;

    /** Attempts per configured API before giving up on a request. */
    private static final int ATTEMPTS_PER_API = 3;

    private final long[] blockedUntil;
    private final AtomicIntegerArray attempts;
    private volatile Sleeper sleeper = Thread::sleep;

    /** Random pause of 1-2s between consecutive LLM calls to stay under provider rate limits. */
    private volatile long minGapMillis = 5_000;

    private volatile long maxGapMillis = 10_000;

    private volatile long lastCallStart;

    // Chức năng: Cập nhật giá trị Pacing.
    /** Sets the pacing range; {@code 0, 0} disables it (used by tests). */
    void setPacing(long minMillis, long maxMillis) {
        this.minGapMillis = minMillis;
        this.maxGapMillis = Math.max(minMillis, maxMillis);
    }

    // Chức năng: Xử lý bước pace trong lớp RotatingLlmClient.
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

    // Chức năng: Cập nhật giá trị Sleeper.
    void setSleeper(Sleeper sleeper) {
        this.sleeper = sleeper;
    }

    // Chức năng: Tạo phản hồi LLM giả lập cho request nhận được.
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

    // Chức năng: Xử lý bước pickApi trong lớp RotatingLlmClient.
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

    // Chức năng: Xử lý bước waitFor trong lớp RotatingLlmClient.
    private long waitFor(int idx) {
        return blockedUntil[idx] - System.currentTimeMillis();
    }

    // Chức năng: Gọi hoặc gửi thông tin tới thành phần đích.
    private String callApi(int idx, LlmRequest request) throws LlmException {
        pace();
        lastCallStart = System.currentTimeMillis();
        lastUsedIndex = idx;
        totalCalls.incrementAndGet();
        attempts.incrementAndGet(idx);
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
            String response = delegate.complete(routed);
            successfulCalls.incrementAndGet(idx);
            return response;
        } catch (LlmException e) {
            failedCalls.incrementAndGet(idx);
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
        }
    }
}
