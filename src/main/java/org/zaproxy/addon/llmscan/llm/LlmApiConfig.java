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

/**
 * One LLM API credential set (endpoint + model + key).
 *
 * <p>Version mới cho phép người dùng nhập số lượng API tùy ý; mỗi entry này là một API. Các cuộc
 * gọi LLM được xoay vòng (round-robin) qua danh sách này để tránh rate-limit.
 */
public final class LlmApiConfig {

    private String endpoint = "";
    private String model = "";
    private String apiKey = "";

    public LlmApiConfig() {}

    public LlmApiConfig(String endpoint, String model, String apiKey) {
        this.endpoint = endpoint == null ? "" : endpoint;
        this.model = model == null ? "" : model;
        this.apiKey = apiKey == null ? "" : apiKey;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public void setEndpoint(String endpoint) {
        this.endpoint = endpoint == null ? "" : endpoint;
    }

    public String getModel() {
        return model;
    }

    public void setModel(String model) {
        this.model = model == null ? "" : model;
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey == null ? "" : apiKey;
    }

    /** Một config được coi là dùng được khi cả 3 trường đều non-blank. */
    public boolean isComplete() {
        return endpoint != null
                && !endpoint.isBlank()
                && model != null
                && !model.isBlank()
                && apiKey != null
                && !apiKey.isBlank();
    }

    public LlmApiConfig copy() {
        return new LlmApiConfig(endpoint, model, apiKey);
    }

    @Override
    public String toString() {
        return "LlmApiConfig{endpoint='" + endpoint + "', model='" + model + "'}";
    }
}
