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
    private static final String ENDPOINT_KEY = BASE_KEY + ".endpoint";
    private static final String MODEL_KEY = BASE_KEY + ".model";
    private static final String API_KEY_KEY = BASE_KEY + ".apikey";
    private static final String TIMEOUT_KEY = BASE_KEY + ".timeout";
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
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public void setTimeoutSeconds(int v) {
        timeoutSeconds = v;
        getConfig().setProperty(TIMEOUT_KEY, v);
    }

    public String getUserPromptTemplate() {
        return userPromptTemplate;
    }

    public void setUserPromptTemplate(String v) {
        userPromptTemplate = v;
        getConfig().setProperty(PROMPT_KEY, v);
    }
}
