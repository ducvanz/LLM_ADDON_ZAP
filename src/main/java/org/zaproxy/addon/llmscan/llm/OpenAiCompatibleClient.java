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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Minimal client for any provider exposing an OpenAI-compatible "/chat/completions" endpoint
 * (OpenAI itself, Azure OpenAI, or self-hosted servers such as Ollama, LM Studio, vLLM,
 * text-generation-webui, etc).
 *
 * <p>Deliberately dependency-light: only {@code java.net.http} and Jackson are used, so this add-on
 * carries no vendor SDK and stays fully isolated from the official ZAP "llm" add-on. Swapping
 * providers is a configuration change (endpoint/model/key), not a code change.
 */
public final class OpenAiCompatibleClient implements LlmClient {

    private static final Logger LOGGER = LogManager.getLogger(OpenAiCompatibleClient.class);

    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public String complete(LlmRequest req) throws LlmException {
        try {
            ObjectNode body = mapper.createObjectNode();
            body.put("model", req.getModel());
            body.put("temperature", req.getTemperature());
            body.put("max_tokens", req.getMaxOutputTokens());

            ArrayNode messages = mapper.createArrayNode();
            if (req.getSystemPrompt() != null && !req.getSystemPrompt().isBlank()) {
                ObjectNode sys = mapper.createObjectNode();
                sys.put("role", "system");
                sys.put("content", req.getSystemPrompt());
                messages.add(sys);
            }
            ObjectNode user = mapper.createObjectNode();
            user.put("role", "user");
            user.put("content", req.getUserPrompt());
            messages.add(user);
            body.set("messages", messages);

            HttpClient client =
                    HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(req.getTimeoutSeconds()))
                            .build();

            HttpRequest.Builder builder =
                    HttpRequest.newBuilder()
                            .uri(URI.create(req.getEndpoint()))
                            .timeout(Duration.ofSeconds(req.getTimeoutSeconds()))
                            .header("Content-Type", "application/json")
                            .POST(
                                    HttpRequest.BodyPublishers.ofString(
                                            mapper.writeValueAsString(body)));

            if (req.getApiKey() != null && !req.getApiKey().isBlank()) {
                builder.header("Authorization", "Bearer " + req.getApiKey());
            }

            HttpResponse<String> resp =
                    client.send(builder.build(), HttpResponse.BodyHandlers.ofString());

            LOGGER.info("LLM response status: {}", resp.statusCode());

            if (resp.statusCode() / 100 != 2) {
                LOGGER.warn(
                        "LLM endpoint returned non-2xx status {}: {}",
                        resp.statusCode(),
                        truncate(resp.body()));
                throw new LlmException(
                        "LLM endpoint returned HTTP "
                                + resp.statusCode()
                                + ": "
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
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                                + truncate(resp.body()),
                        resp.statusCode(),
                        parseRetryAfterMillis(
                                resp.headers().firstValue("retry-after").orElse(null),
                                resp.body()));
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
                                + truncate(resp.body()));
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            }

            JsonNode json = mapper.readTree(resp.body());
            JsonNode choices = json.path("choices");
            if (!choices.isArray() || choices.isEmpty()) {
                LOGGER.warn("LLM response has no 'choices': {}", truncate(resp.body()));
                throw new LlmException(
                        "Unexpected response shape, no 'choices': " + truncate(resp.body()));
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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            JsonNode message = choices.get(0).path("message");
            String finishReason = choices.get(0).path("finish_reason").asText("");
            String content = extractContent(message);
            if (content == null || content.isEmpty()) {
                LOGGER.warn(
                        "LLM returned empty content (finish_reason='{}'): {}",
                        finishReason,
                        truncate(resp.body()));
                throw new LlmException(
                        "LLM returned empty content (finish_reason='"
                                + finishReason
                                + "') rawBody="
                                + truncate(resp.body()));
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
            String content = choices.get(0).path("message").path("content").asText();
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            LOGGER.info("LLM response content length: {} chars", content.length());
            LOGGER.debug("LLM response content: {}", truncate(content));
            return content;

        } catch (LlmException e) {
            throw e;
        } catch (Exception e) {
            LOGGER.error("Failed to call LLM endpoint: {}", e.getMessage(), e);
            throw new LlmException("Failed to call LLM endpoint: " + e.getMessage(), e);
        }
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
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final java.util.regex.Pattern TRY_AGAIN =
            java.util.regex.Pattern.compile(
                    "try again in\\s+(?:(\\d+)h)?(?:(\\d+)m(?!s))?(?:([\\d.]+)s)?(?:([\\d.]+)ms)?",
                    java.util.regex.Pattern.CASE_INSENSITIVE);

    /**
     * Reads the server's retry hint: the {@code Retry-After} header (seconds) or the provider
     * message "Please try again in 4.9s / 1m30s / 850ms". Returns -1 when none is present.
     */
    static long parseRetryAfterMillis(String headerValue, String body) {
        if (headerValue != null) {
            try {
                return (long) (Double.parseDouble(headerValue.trim()) * 1000);
            } catch (NumberFormatException ignored) {
                // fall through to body
            }
        }
        if (body != null) {
            java.util.regex.Matcher m = TRY_AGAIN.matcher(body);
            if (m.find()
                    && (m.group(1) != null
                            || m.group(2) != null
                            || m.group(3) != null
                            || m.group(4) != null)) {
                double ms = 0;
                if (m.group(1) != null) ms += Double.parseDouble(m.group(1)) * 3_600_000;
                if (m.group(2) != null) ms += Double.parseDouble(m.group(2)) * 60_000;
                if (m.group(3) != null) ms += Double.parseDouble(m.group(3)) * 1000;
                if (m.group(4) != null) ms += Double.parseDouble(m.group(4));
                return (long) ms;
            }
        }
        return -1;
    }

    private String truncate(String s) {
        return s == null ? "" : (s.length() > 500 ? s.substring(0, 500) + "..." : s);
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
=======
    private String truncate(String s) {
        return s == null ? "" : (s.length() > 500 ? s.substring(0, 500) + "..." : s);
    }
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

    /**
     * Trích content message theo nhiều dạng provider (string / null / array content-blocks /
     * object). Trả về "" khi không lấy được text nào.
     */
    private String extractContent(JsonNode message) {
        if (message == null || message.isMissingNode() || message.isNull()) {
            return "";
        }
        JsonNode content = message.path("content");
        if (content.isTextual()) {
            return content.asText();
        }
        if (content.isArray()) {
            StringBuilder sb = new StringBuilder();
            for (JsonNode part : content) {
                if (part.isTextual()) {
                    sb.append(part.asText());
                } else if (part.isObject() && part.path("text").isTextual()) {
                    sb.append(part.path("text").asText());
                }
            }
            return sb.toString();
        }
        if (content.isObject() && content.path("text").isTextual()) {
            return content.path("text").asText();
        }
        return "";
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
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
