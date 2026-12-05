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
package org.zaproxy.addon.llmscan;

import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.common.AbstractParam;
import org.zaproxy.addon.llmscan.llm.LlmApiConfig;
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;

public final class LlmScanParam extends AbstractParam {

    private static final String BASE_KEY = "llmscan";
    // Legacy single-API keys (0.0.1 cũ) - giữ để migrate.
    private static final String ENDPOINT_KEY = BASE_KEY + ".endpoint";
    private static final String MODEL_KEY = BASE_KEY + ".model";
    private static final String API_KEY_KEY = BASE_KEY + ".apikey";
    private static final String TIMEOUT_KEY = BASE_KEY + ".timeout";
    // Multi-API keys mới: số lượng tùy ý do người dùng nhập.
    private static final String APIS_COUNT_KEY = BASE_KEY + ".apis.count";
    private static final String APIS_PREFIX = BASE_KEY + ".apis.";

    private final List<LlmApiConfig> apiConfigs = new ArrayList<>();
    private int timeoutSeconds = 90;

    @Override
    protected void parse() {
        timeoutSeconds = getInt(TIMEOUT_KEY, timeoutSeconds);
        apiConfigs.clear();

        int count = 0;
        try {
            count = getConfig().getInt(APIS_COUNT_KEY, 0);
        } catch (Exception e) {
            count = 0;
        }
        for (int i = 0; i < count; i++) {
            String prefix = APIS_PREFIX + i + ".";
            String endpoint = getString(prefix + "endpoint", "");
            String model = getString(prefix + "model", "");
            String apiKey = getString(prefix + "apikey", "");
            if (!endpoint.isBlank() || !model.isBlank() || !apiKey.isBlank()) {
                apiConfigs.add(new LlmApiConfig(endpoint, model, apiKey));
            }
        }
        // File llmscan.env (nếu có) là nguồn cấu hình ưu tiên mỗi lần mở ZAP.
        List<LlmApiConfig> fromEnv = LlmEnvFile.loadDefault();
        if (!fromEnv.isEmpty()) {
            apiConfigs.clear();
            apiConfigs.addAll(fromEnv);
            return;
        }
        // Migrate từ bản cũ 1 API duy nhất nếu chưa có danh sách mới.
        if (apiConfigs.isEmpty()) {
            String endpoint = getString(ENDPOINT_KEY, "");
            String model = getString(MODEL_KEY, "");
            String apiKey = getString(API_KEY_KEY, "");
            if (!endpoint.isBlank() || !model.isBlank() || !apiKey.isBlank()) {
                apiConfigs.add(new LlmApiConfig(endpoint, model, apiKey));
            }
        }
    }

    /** Đã cấu hình khi có ít nhất 1 API complete (endpoint+model+key đều non-blank). */
    public boolean isConfigured() {
        return apiConfigs.stream().anyMatch(LlmApiConfig::isComplete);
    }

    /** Danh sách API (bản copy để tránh mutate trực tiếp). */
    public List<LlmApiConfig> getApiConfigs() {
        List<LlmApiConfig> copy = new ArrayList<>();
        for (LlmApiConfig c : apiConfigs) {
            copy.add(c.copy());
        }
        return copy;
    }

    /** Ghi đè toàn bộ danh sách API và persist. */
    public void setApiConfigs(List<LlmApiConfig> configs) {
        apiConfigs.clear();
        if (configs != null) {
            for (LlmApiConfig c : configs) {
                if (c != null) {
                    apiConfigs.add(c.copy());
                }
            }
        }
        persistApiConfigs();
    }

    /** Chỉ các API complete (dùng được để xoay vòng). */
    public List<LlmApiConfig> getUsableApiConfigs() {
        List<LlmApiConfig> usable = new ArrayList<>();
        for (LlmApiConfig c : apiConfigs) {
            if (c != null && c.isComplete()) {
                usable.add(c.copy());
            }
        }
        return usable;
    }

    private void persistApiConfigs() {
        getConfig().setProperty(APIS_COUNT_KEY, apiConfigs.size());
        for (int i = 0; i < apiConfigs.size(); i++) {
            String prefix = APIS_PREFIX + i + ".";
            LlmApiConfig c = apiConfigs.get(i);
            getConfig().setProperty(prefix + "endpoint", c.getEndpoint());
            getConfig().setProperty(prefix + "model", c.getModel());
            getConfig().setProperty(prefix + "apikey", c.getApiKey());
        }
        // Đồng bộ legacy keys với entry đầu tiên để tương thích ngược.
        if (!apiConfigs.isEmpty()) {
            getConfig().setProperty(ENDPOINT_KEY, apiConfigs.get(0).getEndpoint());
            getConfig().setProperty(MODEL_KEY, apiConfigs.get(0).getModel());
            getConfig().setProperty(API_KEY_KEY, apiConfigs.get(0).getApiKey());
        }
    }

    // ---- Backward-compat: single API = entry đầu tiên ----

    public String getEndpoint() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getEndpoint();
    }

    public void setEndpoint(String v) {
        ensureFirst();
        apiConfigs.get(0).setEndpoint(v);
        getConfig().setProperty(ENDPOINT_KEY, v);
        persistApiConfigs();
    }

    public String getModel() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getModel();
    }

    public void setModel(String v) {
        ensureFirst();
        apiConfigs.get(0).setModel(v);
        getConfig().setProperty(MODEL_KEY, v);
        persistApiConfigs();
    }

    public String getApiKey() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getApiKey();
    }

    public void setApiKey(String v) {
        ensureFirst();
        apiConfigs.get(0).setApiKey(v);
        getConfig().setProperty(API_KEY_KEY, v);
        persistApiConfigs();
    }

    private void ensureFirst() {
        if (apiConfigs.isEmpty()) {
            apiConfigs.add(new LlmApiConfig());
        }
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public void setTimeoutSeconds(int v) {
        timeoutSeconds = v;
        getConfig().setProperty(TIMEOUT_KEY, v);
    }
}
