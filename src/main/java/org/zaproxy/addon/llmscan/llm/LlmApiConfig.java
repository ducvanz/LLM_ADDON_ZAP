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

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public LlmApiConfig() {}

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public LlmApiConfig(String endpoint, String model, String apiKey) {
        this.endpoint = endpoint == null ? "" : endpoint;
        this.model = model == null ? "" : model;
        this.apiKey = apiKey == null ? "" : apiKey;
    }

    // Chức năng: Trả về giá trị Endpoint.
    public String getEndpoint() {
        return endpoint;
    }

    // Chức năng: Cập nhật giá trị Endpoint.
    public void setEndpoint(String endpoint) {
        this.endpoint = endpoint == null ? "" : endpoint;
    }

    // Chức năng: Trả về giá trị Model.
    public String getModel() {
        return model;
    }

    // Chức năng: Cập nhật giá trị Model.
    public void setModel(String model) {
        this.model = model == null ? "" : model;
    }

    // Chức năng: Trả về giá trị ApiKey.
    public String getApiKey() {
        return apiKey;
    }

    // Chức năng: Cập nhật giá trị ApiKey.
    public void setApiKey(String apiKey) {
        this.apiKey = apiKey == null ? "" : apiKey;
    }

    // Chức năng: Kiểm tra trạng thái Complete.
    /** Một config được coi là dùng được khi cả 3 trường đều non-blank. */
    public boolean isComplete() {
        return endpoint != null
                && !endpoint.isBlank()
                && model != null
                && !model.isBlank()
                && apiKey != null
                && !apiKey.isBlank();
    }

    // Chức năng: Xử lý bước copy trong lớp LlmApiConfig.
    public LlmApiConfig copy() {
        return new LlmApiConfig(endpoint, model, apiKey);
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    @Override
    public String toString() {
        return "LlmApiConfig{endpoint='" + endpoint + "', model='" + model + "'}";
    }
}
