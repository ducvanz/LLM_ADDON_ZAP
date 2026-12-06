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
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.common.AbstractParam;
import org.zaproxy.addon.llmscan.llm.LlmApiConfig;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

public final class LlmScanParam extends AbstractParam {

    private static final String BASE_KEY = "llmscan";
    // Legacy single-API keys (0.0.1 cũ) - giữ để migrate.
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
=======
=======
import org.parosproxy.paros.common.AbstractParam;

/**
 * Persisted configuration for this add-on. Stored separately from (and not shared with) the
 * official "llm" add-on's own options - keeping the two add-ons fully independent.
 *
 * <p>Users must configure the endpoint, model and API key through the ZAP Options panel before
 * using this add-on.
 *
 * <p>SECURITY NOTE: the API key is currently stored as plain config, matching the simplest possible
 * add-on options pattern. Before shipping this beyond local/lab use, wire it into ZAP's existing
 * encrypted-credential storage (see the "network"/authentication add-ons for the pattern) instead
 * of a plain string.
 */
public final class LlmScanParam extends AbstractParam {

    private static final String BASE_KEY = "llmscan";
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final String ENDPOINT_KEY = BASE_KEY + ".endpoint";
    private static final String MODEL_KEY = BASE_KEY + ".model";
    private static final String API_KEY_KEY = BASE_KEY + ".apikey";
    private static final String TIMEOUT_KEY = BASE_KEY + ".timeout";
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
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // File llmscan.env (nếu có) là nguồn cấu hình ưu tiên mỗi lần mở ZAP.
        List<LlmApiConfig> fromEnv = LlmEnvFile.loadDefault();
        if (!fromEnv.isEmpty()) {
            apiConfigs.clear();
            apiConfigs.addAll(fromEnv);
            return;
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
=======
    private static final String PROMPT_KEY = BASE_KEY + ".userprompttemplate";

    private String endpoint = "";
    private String model = "";
    private String apiKey = "";
    private int timeoutSeconds = 90;
    private String userPromptTemplate = PromptTemplates.DEFAULT_USER_PROMPT_TEMPLATE;

    @Override
    protected void parse() {
        endpoint = getString(ENDPOINT_KEY, endpoint);
        model = getString(MODEL_KEY, model);
        apiKey = getString(API_KEY_KEY, apiKey);
        timeoutSeconds = getInt(TIMEOUT_KEY, timeoutSeconds);
        userPromptTemplate = getString(PROMPT_KEY, userPromptTemplate);
    }

    public boolean isConfigured() {
        return endpoint != null
                && !endpoint.isBlank()
                && model != null
                && !model.isBlank()
                && apiKey != null
                && !apiKey.isBlank();
    }

    public String getEndpoint() {
        return endpoint;
    }

    public void setEndpoint(String v) {
        endpoint = v;
        getConfig().setProperty(ENDPOINT_KEY, v);
    }

    public String getModel() {
        return model;
    }

    public void setModel(String v) {
        model = v;
        getConfig().setProperty(MODEL_KEY, v);
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String v) {
        apiKey = v;
        getConfig().setProperty(API_KEY_KEY, v);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public void setTimeoutSeconds(int v) {
        timeoutSeconds = v;
        getConfig().setProperty(TIMEOUT_KEY, v);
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
=======
<<<<<<< HEAD
=======

    public String getUserPromptTemplate() {
        return userPromptTemplate;
    }

    public void setUserPromptTemplate(String v) {
        userPromptTemplate = v;
        getConfig().setProperty(PROMPT_KEY, v);
    }
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
