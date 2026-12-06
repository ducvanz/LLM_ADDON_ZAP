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

    public String getEndpoint() {
        return endpoint;
    }

    public String getApiKey() {
        return apiKey;
    }

    public String getModel() {
        return model;
    }

    public String getSystemPrompt() {
        return systemPrompt;
    }

    public String getUserPrompt() {
        return userPrompt;
    }

    public double getTemperature() {
        return temperature;
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public int getMaxOutputTokens() {
        return maxOutputTokens;
    }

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
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
<<<<<<< HEAD
        private int timeoutSeconds = 9000;
        private int maxOutputTokens = 16000;
=======
        private int timeoutSeconds = 90;
        private int maxOutputTokens = 4096;
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

        public Builder endpoint(String v) {
            this.endpoint = v;
            return this;
        }

        public Builder apiKey(String v) {
            this.apiKey = v;
            return this;
        }

        public Builder model(String v) {
            this.model = v;
            return this;
        }

        public Builder systemPrompt(String v) {
            this.systemPrompt = v;
            return this;
        }

        public Builder userPrompt(String v) {
            this.userPrompt = v;
            return this;
        }

        public Builder temperature(double v) {
            this.temperature = v;
            return this;
        }

        public Builder timeoutSeconds(int v) {
            this.timeoutSeconds = v;
            return this;
        }

        public Builder maxOutputTokens(int v) {
            this.maxOutputTokens = v;
            return this;
        }

        public LlmRequest build() {
            return new LlmRequest(this);
        }
    }
}
