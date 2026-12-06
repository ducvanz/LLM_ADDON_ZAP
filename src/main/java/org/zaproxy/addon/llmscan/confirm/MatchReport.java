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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Result of evaluating one request's confirmation criteria.
 *
 * <p>Version mới (LLM verify 2 bước): mỗi verification request mang chuỗi {@code matching} mô tả
 * cách match; hệ thống gọi LLM lần 2 với (matching + response thực tế), LLM chỉ trả về {@code true}
 * / {@code fail}. {@link #isConfirmed()} là verdict của LLM lần 2, {@link #getVerifierRaw()} là
 * toàn bộ text LLM lần 2 trả về.
 *
 * <p>Legacy (0.0.1 cũ): {@code match} map thủ công + {@code match_status}/{@code match_headers} so
 * bằng {@link ResponseMatcher}. Vẫn giữ để tương thích ngược.
 */
public final class MatchReport {

    private final String sequenceName;
    private final String requestLabel;
    private final Map<String, String> expected;
    private final Map<String, String> actual;
    private final Integer expectedStatus;
    private final Integer actualStatus;
    private final Map<String, String> expectedHeaders;
    private final Map<String, String> actualHeaders;
    private final boolean confirmed;

    /** Chuỗi matching mô tả (version mới), null nếu là legacy report. */
    private final String matching;

    /** Toàn bộ raw text LLM lần 2 trả về (version mới), null nếu là legacy report. */
    private final String verifierRaw;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public MatchReport(
            String sequenceName,
            String requestLabel,
            Map<String, String> expected,
            Map<String, String> actual,
            boolean confirmed) {
        this(sequenceName, requestLabel, expected, actual, null, null, null, null, confirmed);
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public MatchReport(
            String sequenceName,
            String requestLabel,
            Map<String, String> expected,
            Map<String, String> actual,
            Integer expectedStatus,
            Integer actualStatus,
            Map<String, String> expectedHeaders,
            Map<String, String> actualHeaders,
            boolean confirmed) {
        this(
                sequenceName,
                requestLabel,
                expected,
                actual,
                expectedStatus,
                actualStatus,
                expectedHeaders,
                actualHeaders,
                confirmed,
                null,
                null);
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public MatchReport(
            String sequenceName,
            String requestLabel,
            Map<String, String> expected,
            Map<String, String> actual,
            Integer expectedStatus,
            Integer actualStatus,
            Map<String, String> expectedHeaders,
            Map<String, String> actualHeaders,
            boolean confirmed,
            String matching,
            String verifierRaw) {
        this.sequenceName = sequenceName;
        this.requestLabel = requestLabel;
        this.expected = copy(expected);
        this.actual = copy(actual);
        this.expectedStatus = expectedStatus;
        this.actualStatus = actualStatus;
        this.expectedHeaders = copy(expectedHeaders);
        this.actualHeaders = copy(actualHeaders);
        this.confirmed = confirmed;
        this.matching = matching;
        this.verifierRaw = verifierRaw;
    }

    // Chức năng: Tạo MatchReport ở định dạng dành cho verifier LLM.
    /** Tạo report cho flow LLM verify 2 bước (version mới). */
    public static MatchReport forLlmVerify(
            String sequenceName,
            String requestLabel,
            String matching,
            String verifierRaw,
            boolean confirmed) {
        return new MatchReport(
                sequenceName,
                requestLabel,
                null,
                null,
                null,
                null,
                null,
                null,
                confirmed,
                matching,
                verifierRaw);
    }

    private static Map<String, String> copy(Map<String, String> source) {
        return source == null || source.isEmpty()
                ? new LinkedHashMap<>()
                : new LinkedHashMap<>(source);
    }

    // Chức năng: Trả về giá trị SequenceName.
    public String getSequenceName() {
        return sequenceName;
    }

    // Chức năng: Trả về giá trị RequestLabel.
    public String getRequestLabel() {
        return requestLabel;
    }

    public Map<String, String> getExpected() {
        return expected;
    }

    /** Matched body field/value pairs found in the response (evidence). */
    public Map<String, String> getActual() {
        return actual;
    }

    // Chức năng: Trả về giá trị ExpectedStatus.
    /** Expected HTTP status code, or {@code null} if not declared. */
    public Integer getExpectedStatus() {
        return expectedStatus;
    }

    // Chức năng: Trả về giá trị ActualStatus.
    /** Actual HTTP status code, or {@code null} if status was not declared as a criterion. */
    public Integer getActualStatus() {
        return actualStatus;
    }

    /** Expected header name -> value pairs, or empty if none declared. */
    public Map<String, String> getExpectedHeaders() {
        return expectedHeaders;
    }

    /** Matched header name -> value pairs found in the response (evidence). */
    public Map<String, String> getActualHeaders() {
        return actualHeaders;
    }

    // Chức năng: Kiểm tra trạng thái Confirmed.
    /** The vulnerability confirmation flag - {@code true} when all declared criteria matched. */
    public boolean isConfirmed() {
        return confirmed;
    }

    // Chức năng: Trả về giá trị Matching.
    /** Chuỗi matching mô tả (version mới), hoặc {@code null} nếu là legacy report. */
    public String getMatching() {
        return matching;
    }

    // Chức năng: Trả về giá trị VerifierRaw.
    /** Toàn bộ raw text LLM lần 2 trả về (version mới), hoặc {@code null} nếu legacy. */
    public String getVerifierRaw() {
        return verifierRaw;
    }

    // Chức năng: Kiểm tra trạng thái LlmVerified.
    /** {@code true} nếu report này thuộc flow LLM verify 2 bước (có matching). */
    public boolean isLlmVerified() {
        return matching != null && !matching.isBlank();
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    /**
     * A single-line summary of the whole match result, including the declared criteria (expected)
     * and the matching evidence (actual). Intended for logging/output purposes.
     */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("MatchReport{");
        sb.append("sequence='").append(sequenceName).append('\'');
        sb.append(", request='").append(requestLabel).append('\'');
        sb.append(", confirmed=").append(confirmed);
        if (matching != null && !matching.isBlank()) {
            sb.append(", matching='").append(matching).append('\'');
            sb.append(", verifierRaw='").append(verifierRaw).append('\'');
        }
        if (!expected.isEmpty()) {
            sb.append(", match=").append(expected);
            if (!actual.isEmpty()) {
                sb.append(" actual=").append(actual);
            }
        }
        if (expectedStatus != null) {
            sb.append(", status=").append(expectedStatus).append("->").append(actualStatus);
        }
        if (!expectedHeaders.isEmpty()) {
            sb.append(", headers=").append(expectedHeaders);
            if (!actualHeaders.isEmpty()) {
                sb.append(" actual=").append(actualHeaders);
            }
        }
        return sb.append('}').toString();
    }
}
