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

/** Immutable, provider-agnostic request sent to an {@link LlmClient}. */
public final class LlmRequest {

    private final String endpoint;
    private final String apiKey;
    private final String model;
    private final String systemPrompt;
    private final String userPrompt;
    private final double temperature;
    private final int timeoutSeconds;
    private final int maxOutputTokens;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private LlmRequest(Builder b) {
        this.endpoint = b.endpoint;
        this.apiKey = b.apiKey;
        this.model = b.model;
        this.systemPrompt = b.systemPrompt;
        this.userPrompt = b.userPrompt;
        this.temperature = b.temperature;
        this.timeoutSeconds = b.timeoutSeconds;
        this.maxOutputTokens = b.maxOutputTokens;
    }

    // Chức năng: Trả về giá trị Endpoint.
    public String getEndpoint() {
        return endpoint;
    }

    // Chức năng: Trả về giá trị ApiKey.
    public String getApiKey() {
        return apiKey;
    }

    // Chức năng: Trả về giá trị Model.
    public String getModel() {
        return model;
    }

    // Chức năng: Trả về giá trị SystemPrompt.
    public String getSystemPrompt() {
        return systemPrompt;
    }

    // Chức năng: Trả về giá trị UserPrompt.
    public String getUserPrompt() {
        return userPrompt;
    }

    // Chức năng: Trả về giá trị Temperature.
    public double getTemperature() {
        return temperature;
    }

    // Chức năng: Trả về giá trị TimeoutSeconds.
    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    // Chức năng: Trả về giá trị MaxOutputTokens.
    public int getMaxOutputTokens() {
        return maxOutputTokens;
    }

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String endpoint;
        private String apiKey;
        private String model;
        private String systemPrompt = "";
        private String userPrompt;
        private double temperature = 0.0;
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;

        // Chức năng: Cập nhật endpoint trong builder của LlmRequest.
        public Builder endpoint(String v) {
            this.endpoint = v;
            return this;
        }

        // Chức năng: Cập nhật API key trong builder của LlmRequest.
        public Builder apiKey(String v) {
            this.apiKey = v;
            return this;
        }

        // Chức năng: Cập nhật tên model trong builder của LlmRequest.
        public Builder model(String v) {
            this.model = v;
            return this;
        }

        // Chức năng: Cập nhật system prompt trong builder của LlmRequest.
        public Builder systemPrompt(String v) {
            this.systemPrompt = v;
            return this;
        }

        // Chức năng: Xử lý bước userPrompt trong lớp LlmRequest.
        public Builder userPrompt(String v) {
            this.userPrompt = v;
            return this;
        }

        // Chức năng: Xử lý bước temperature trong lớp LlmRequest.
        public Builder temperature(double v) {
            this.temperature = v;
            return this;
        }

        // Chức năng: Xử lý bước timeoutSeconds trong lớp LlmRequest.
        public Builder timeoutSeconds(int v) {
            this.timeoutSeconds = v;
            return this;
        }

        // Chức năng: Xử lý bước maxOutputTokens trong lớp LlmRequest.
        public Builder maxOutputTokens(int v) {
            this.maxOutputTokens = v;
            return this;
        }

        // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
        public LlmRequest build() {
            return new LlmRequest(this);
        }
    }
}
