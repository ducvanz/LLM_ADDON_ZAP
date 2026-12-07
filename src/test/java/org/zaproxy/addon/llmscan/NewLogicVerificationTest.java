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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.confirm.LlmVerifier;
import org.zaproxy.addon.llmscan.llm.LlmApiConfig;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmException;
import org.zaproxy.addon.llmscan.llm.LlmRequest;
import org.zaproxy.addon.llmscan.llm.RotatingLlmClient;
import org.zaproxy.addon.llmscan.parser.LlmResponseParser;
import org.zaproxy.addon.llmscan.parser.model.ImportResult;

class NewLogicVerificationTest {

    // Chức năng: Kiểm tra điều kiện shouldParseNewMatchingObjectForm.
    @Test
    void shouldParseNewMatchingObjectForm() {
        String raw =
                "{\"sequences\":[{\"name\":\"s\",\"requests\":[{"
                        + "\"method\":\"GET\",\"url\":\"https://t/users/1\","
                        + "\"match\":{\"matching\":\"Kiểm tra tài khoản test1@gmail.com có trạng thái admin=true\"}"
                        + "}]}]}";
        ImportResult r = new LlmResponseParser().parse(raw);
        assertThat(r.getRejected()).isEmpty();
        assertThat(r.getSequences().get(0).getRequests().get(0).getMatching())
                .isEqualTo("Kiểm tra tài khoản test1@gmail.com có trạng thái admin=true");
        assertThat(r.getSequences().get(0).getRequests().get(0).hasMatching()).isTrue();
        assertThat(r.getSequences().get(0).getRequests().get(0).hasMatchCriteria()).isTrue();
        // form mới không đổ vào legacy map
        assertThat(r.getSequences().get(0).getRequests().get(0).getMatch()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldParsePlainStringMatchingAndEmpty.
    @Test
    void shouldParsePlainStringMatchingAndEmpty() {
        String raw =
                "{\"requests\":["
                        + "{\"method\":\"GET\",\"url\":\"https://t/a\",\"match\":\"Kiểm tra admin=true\"},"
                        + "{\"method\":\"GET\",\"url\":\"https://t/b\",\"match\":{}}"
                        + "]}";
        ImportResult r = new LlmResponseParser().parse(raw);
        assertThat(r.getSequences().get(0).getRequests().get(0).getMatching())
                .isEqualTo("Kiểm tra admin=true");
        assertThat(r.getSequences().get(0).getRequests().get(1).getMatching()).isNull();
        assertThat(r.getSequences().get(0).getRequests().get(1).hasMatchCriteria()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldRotateRoundRobin.
    @Test
    void shouldRotateRoundRobin() throws Exception {
        List<LlmApiConfig> configs =
                List.of(
                        new LlmApiConfig("https://a", "m1", "k1"),
                        new LlmApiConfig("https://b", "m2", "k2"),
                        new LlmApiConfig("https://c", "m3", "k3"));
        List<String> usedModels = new java.util.ArrayList<>();
        LlmClient fake =
                new LlmClient() {
                    // Chức năng: Tạo phản hồi LLM giả lập cho request nhận được.
                    @Override
                    public String complete(LlmRequest request) throws LlmException {
                        usedModels.add(request.getModel());
                        return "true";
                    }
                };
        RotatingLlmClient rotating = new RotatingLlmClient(configs, fake);
        LlmRequest base =
                LlmRequest.builder().systemPrompt("s").userPrompt("u").timeoutSeconds(5).build();
        for (int i = 0; i < 4; i++) {
            rotating.complete(base);
        }
        assertThat(usedModels).containsExactly("m1", "m2", "m3", "m1");
    }

    // Chức năng: Kiểm tra điều kiện shouldParseVerifierVerdictTrueOnly.
    @Test
    void shouldParseVerifierVerdictTrueOnly() {
        assertThat(LlmVerifier.parseVerdict("true")).isTrue();
        assertThat(LlmVerifier.parseVerdict(" True ")).isTrue();
        assertThat(LlmVerifier.parseVerdict("```\ntrue\n```")).isTrue();
        assertThat(LlmVerifier.parseVerdict("fail")).isFalse();
        assertThat(LlmVerifier.parseVerdict("False")).isFalse();
        assertThat(LlmVerifier.parseVerdict("")).isFalse();
        assertThat(LlmVerifier.parseVerdict(null)).isFalse();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // promptsMustDescribeMatchingStringAndSecondCall.
    @Test
    void promptsMustDescribeMatchingStringAndSecondCall() {
        String sys =
                PromptTemplates.getSystemPromptForVulnerability(
                        PromptTemplates.VulnerabilityType.MASS_ASSIGNMENT);
        assertThat(sys).contains("\"matching\"");
        assertThat(sys).contains("test1@gmail.com");
        assertThat(PromptTemplates.VERIFY_SYSTEM_PROMPT).contains("fail");
        String user =
                PromptTemplates.buildVerifyUserPrompt(
                        "Kiểm tra tài khoản test1@gmail.com có trạng thái admin=true",
                        "GET https://t/users/1",
                        200,
                        java.util.Map.of(),
                        "{\"admin\":true}");
        assertThat(user).contains("test1@gmail.com");
        assertThat(user).contains("true or fail");
    }
}
