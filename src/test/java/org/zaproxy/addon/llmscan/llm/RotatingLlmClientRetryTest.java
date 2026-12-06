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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class RotatingLlmClientRetryTest {

    private static LlmApiConfig config(String name) {
        LlmApiConfig c = new LlmApiConfig();
        c.setEndpoint("http://" + name);
        c.setModel("m");
        c.setApiKey("k");
        return c;
    }

    private static LlmRequest request() {
        return LlmRequest.builder().userPrompt("hi").build();
    }

    @Test
    void shouldFailOverToOtherApiOnRateLimit() throws Exception {
        List<String> used = new ArrayList<>();
        LlmClient delegate =
                req -> {
                    used.add(req.getEndpoint());
                    if (req.getEndpoint().equals("http://a")) {
                        throw new LlmException("limited", 429, 5000);
                    }
                    return "ok";
                };
        RotatingLlmClient client =
                new RotatingLlmClient(List.of(config("a"), config("b")), delegate);
        List<Long> sleeps = new ArrayList<>();
        client.setSleeper(sleeps::add);
        client.setPacing(0, 0);

        assertThat(client.complete(request())).isEqualTo("ok");

        assertThat(used).containsExactly("http://a", "http://b");
        assertThat(sleeps).isEmpty();
    }

    @Test
    void shouldWaitForServerHintWhenAllApisAreLimited() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        LlmClient delegate =
                req -> {
                    if (calls.incrementAndGet() <= 2) {
                        throw new LlmException("limited", 429, 4000);
                    }
                    return "ok";
                };
        RotatingLlmClient client =
                new RotatingLlmClient(List.of(config("a"), config("b")), delegate);
        List<Long> sleeps = new ArrayList<>();
        client.setSleeper(sleeps::add);
        client.setPacing(0, 0);

        assertThat(client.complete(request())).isEqualTo("ok");

        assertThat(sleeps).hasSize(1);
        assertThat(sleeps.get(0)).isBetween(3000L, 5000L);
    }

    @Test
    void shouldNotRetryAuthErrorsAndShouldFailFastOnLongQuotaWaits() {
        RotatingLlmClient auth =
                new RotatingLlmClient(
                        List.of(config("a")),
                        req -> {
                            throw new LlmException("bad key", 401, -1);
                        });
        assertThatThrownBy(() -> auth.complete(request())).isInstanceOf(LlmException.class);
        assertThat(auth.getTotalCalls()).isEqualTo(1);

        RotatingLlmClient daily =
                new RotatingLlmClient(
                        List.of(config("a")),
                        req -> {
                            throw new LlmException("daily", 429, 16 * 60_000L);
                        });
        List<Long> sleeps = new ArrayList<>();
        daily.setSleeper(sleeps::add);
        daily.setPacing(0, 0);
        assertThatThrownBy(() -> daily.complete(request())).isInstanceOf(LlmException.class);
        assertThat(sleeps).isEmpty();
    }

    @Test
    void shouldParseRetryHints() {
        assertThat(
                        OpenAiCompatibleClient.parseRetryAfterMillis(
                                null, "Please try again in 4.9125s."))
                .isEqualTo(4912);
        assertThat(OpenAiCompatibleClient.parseRetryAfterMillis(null, "try again in 16m30.144s"))
                .isEqualTo(990144);
        assertThat(OpenAiCompatibleClient.parseRetryAfterMillis(null, "try again in 850ms"))
                .isEqualTo(850);
        assertThat(OpenAiCompatibleClient.parseRetryAfterMillis("3", "x")).isEqualTo(3000);
        assertThat(OpenAiCompatibleClient.parseRetryAfterMillis(null, "nothing")).isEqualTo(-1);
    }

    @Test
<<<<<<< HEAD
    void shouldPauseFiveToTenSecondsBetweenCalls() throws Exception {
=======
<<<<<<< HEAD
    void shouldPauseFiveToTenSecondsBetweenCalls() throws Exception {
=======
<<<<<<< HEAD
    void shouldPauseFiveToTenSecondsBetweenCalls() throws Exception {
=======
<<<<<<< HEAD
    void shouldPauseFiveToTenSecondsBetweenCalls() throws Exception {
=======
<<<<<<< HEAD
    void shouldPauseFiveToTenSecondsBetweenCalls() throws Exception {
=======
    void shouldPauseOneToTwoSecondsBetweenCalls() throws Exception {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        RotatingLlmClient client = new RotatingLlmClient(List.of(config("a")), req -> "ok");
        List<Long> sleeps = new ArrayList<>();
        client.setSleeper(sleeps::add);

        client.complete(request());
        client.complete(request());

        assertThat(sleeps).hasSize(1);
<<<<<<< HEAD
        assertThat(sleeps.get(0)).isBetween(5000L, 10_000L);
=======
<<<<<<< HEAD
        assertThat(sleeps.get(0)).isBetween(5000L, 10_000L);
=======
<<<<<<< HEAD
        assertThat(sleeps.get(0)).isBetween(5000L, 10_000L);
=======
<<<<<<< HEAD
        assertThat(sleeps.get(0)).isBetween(5000L, 10_000L);
=======
<<<<<<< HEAD
        assertThat(sleeps.get(0)).isBetween(5000L, 10_000L);
=======
        assertThat(sleeps.get(0)).isBetween(1L, 2000L);
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }
}
