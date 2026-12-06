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

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.addon.llmscan.PromptTemplates;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmException;
import org.zaproxy.addon.llmscan.llm.LlmRequest;

/**
 * Xác nhận lỗ hổng bằng LLM lần thứ 2 (version mới).
 *
 * <p>Flow: LLM lần 1 sinh request kèm {@code match: {"matching": "<mô tả>"}}. Sau khi request xác
 * minh được thực thi và có response thực tế, verifier lấy (matching + response) gọi LLM lần 2. LLM
 * lần 2 CHỈ trả về {@code true} hoặc {@code fail}.
 */
public final class LlmVerifier {

    private static final Logger LOGGER = LogManager.getLogger(LlmVerifier.class);
    private static final Pattern CODE_FENCE =
            Pattern.compile("```(?:json|text)?\\s*([\\s\\S]*?)```", Pattern.CASE_INSENSITIVE);

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private LlmVerifier() {}

    /** Kết quả 1 lần verify: verdict + raw text LLM trả về (để in ra Output tab). */
    public static final class VerifyResult {
        private final boolean confirmed;
        private final String rawResponse;
        private final String systemPrompt;
        private final String userPrompt;

        // Chức năng: Xử lý bước VerifyResult trong lớp LlmVerifier.
        public VerifyResult(boolean confirmed, String rawResponse) {
            this(confirmed, rawResponse, null, null);
        }

        // Chức năng: Xử lý bước VerifyResult trong lớp LlmVerifier.
        public VerifyResult(
                boolean confirmed, String rawResponse, String systemPrompt, String userPrompt) {
            this.confirmed = confirmed;
            this.rawResponse = rawResponse;
            this.systemPrompt = systemPrompt;
            this.userPrompt = userPrompt;
        }

        // Chức năng: Kiểm tra trạng thái Confirmed.
        public boolean isConfirmed() {
            return confirmed;
        }

        // Chức năng: Trả về giá trị RawResponse.
        public String getRawResponse() {
            return rawResponse;
        }

        // Chức năng: Trả về giá trị SystemPrompt.
        public String getSystemPrompt() {
            return systemPrompt;
        }

        // Chức năng: Trả về giá trị UserPrompt.
        public String getUserPrompt() {
            return userPrompt;
        }
    }

    // Chức năng: Gửi bằng chứng tới verifier LLM và phân tích kết quả xác minh.
    /**
     * Gọi LLM để xác nhận.
     *
     * @param llmClient client xoay vòng (round-robin) - mỗi lần gọi sẽ dùng API kế tiếp
     * @param matching chuỗi mô tả cách match do LLM lần 1 sinh ra
     * @param requestLabel ví dụ "GET https://..."
     * @param statusCode HTTP status thực tế
     * @param responseHeaders headers thực tế
     * @param responseBody body thực tế
     * @param timeoutSeconds timeout cho call verify
     */
    public static VerifyResult verify(
            LlmClient llmClient,
            String matching,
            String requestLabel,
            int statusCode,
            Map<String, String> responseHeaders,
            String responseBody,
            int timeoutSeconds)
            throws LlmException {
        return verify(
                llmClient,
                PromptTemplates.VERIFY_SYSTEM_PROMPT,
                matching,
                requestLabel,
                statusCode,
                responseHeaders,
                responseBody,
                timeoutSeconds);
    }

    // Chức năng: Gửi bằng chứng tới verifier LLM và phân tích kết quả xác minh.
    /** Same as above with the verifier system prompt chosen by the caller (per vulnerability). */
    public static VerifyResult verify(
            LlmClient llmClient,
            String systemPrompt,
            String matching,
            String requestLabel,
            int statusCode,
            Map<String, String> responseHeaders,
            String responseBody,
            int timeoutSeconds)
            throws LlmException {
        if (matching == null || matching.isBlank()) {
            return new VerifyResult(false, "");
        }
        String userPrompt =
                PromptTemplates.buildVerifyUserPrompt(
                        matching, requestLabel, statusCode, responseHeaders, responseBody);
        LlmRequest request =
                LlmRequest.builder()
                        // endpoint/model/key sẽ bị RotatingLlmClient thay bằng API xoay vòng;
                        // để trống ở đây nếu caller chưa set.
                        .systemPrompt(systemPrompt)
                        .userPrompt(userPrompt)
                        .timeoutSeconds(timeoutSeconds)
                        .temperature(0.0)
                        .maxOutputTokens(512)
                        .build();
        String raw = llmClient.complete(request);
        boolean confirmed = parseVerdict(raw);
        LOGGER.info(
                "LLM verify: matching='{}' -> raw='{}' -> {}", matching, truncate(raw), confirmed);
        return new VerifyResult(confirmed, raw, request.getSystemPrompt(), request.getUserPrompt());
    }

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    /**
     * Parse verdict: chỉ {@code true} (case-insensitive, cho phép fence/prose bao quanh) mới là
     * confirmed; mọi thứ khác (fail/false/no/...) đều là không confirm.
     */
    public static boolean parseVerdict(String raw) {
        if (raw == null) {
            return false;
        }
        String text = raw.trim();
        if (text.isEmpty()) {
            return false;
        }
        Matcher m = CODE_FENCE.matcher(text);
        if (m.find()) {
            text = m.group(1).trim();
        }
        String lower = text.toLowerCase();
        // Lấy token đầu tiên có nghĩa.
        // Ưu tiên true tuyệt đối; "fail" hoặc bất kỳ token nào khác đều = false.
        if (lower.equals("true") || lower.startsWith("true\n") || lower.startsWith("true ")) {
            return true;
        }
        // Trường hợp LLM trả "true." / "true," / "\"true\"" ...
        String stripped = lower.replaceAll("[^a-z]", "");
        // stripped ví dụ "true" từ "True." ; nhưng "nottrue" cũng thành "nottrue" nên check equals.
        if (stripped.equals("true")) {
            return true;
        }
        return false;
    }

    // Chức năng: Rút gọn nội dung để không vượt giới hạn đầu vào.
    private static String truncate(String s) {
        return s == null ? "" : (s.length() > 500 ? s.substring(0, 500) + "..." : s);
    }
}
