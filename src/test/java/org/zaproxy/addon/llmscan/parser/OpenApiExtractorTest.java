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
package org.zaproxy.addon.llmscan.parser;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class OpenApiExtractorTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private OpenApiExtractor extractor;

    @BeforeEach
    void setUp() {
        extractor = new OpenApiExtractor();
    }

    @Test
    void shouldExtractSimpleGetEndpoint() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/users\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"example\":10}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.isArray()).isTrue();
        assertThat(apis.size()).isEqualTo(1);
        assertThat(apis.get(0).get("path").asText()).isEqualTo("/users");
        assertThat(apis.get(0).get("method").asText()).isEqualTo("GET");
        assertThat(apis.get(0).get("parameters").get("limit").asInt()).isEqualTo(10);
    }

    @Test
    void shouldExtractPostEndpointWithBody() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/users\":{"
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"required\":true,"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"properties\":{"
                        + "                \"name\":{\"type\":\"string\",\"example\":\"Alice\"},"
                        + "                \"email\":{\"type\":\"string\",\"example\":\"alice@example.com\"}"
                        + "              }"
                        + "            }"
                        + "          }"
                        + "        }"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis).hasSize(1);
        JsonNode params = apis.get(0).get("parameters");
        assertThat(params.get("name").asText()).isEqualTo("Alice");
        assertThat(params.get("email").asText()).isEqualTo("alice@example.com");
    }

    @Test
    void shouldResolveRefAndExtract() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"components\":{"
                        + "  \"schemas\":{"
                        + "    \"User\":{"
                        + "      \"type\":\"object\","
                        + "      \"properties\":{"
                        + "        \"id\":{\"type\":\"integer\",\"example\":42},"
                        + "        \"name\":{\"type\":\"string\",\"example\":\"Bob\"}"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "},"
                        + "\"paths\":{"
                        + "  \"/users/{id}\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\"}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis).hasSize(1);
        assertThat(apis.get(0).get("parameters").get("id").asInt()).isEqualTo(0);
    }

    @Test
    void shouldUseResponseFieldsForParameterlessGet() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/status\":{"
                        + "    \"get\":{"
                        + "      \"responses\":{"
                        + "        \"200\":{"
                        + "          \"description\":\"OK\","
                        + "          \"content\":{"
                        + "            \"application/json\":{"
                        + "              \"schema\":{"
                        + "                \"type\":\"object\","
                        + "                \"properties\":{"
                        + "                  \"admin\":{\"type\":\"boolean\",\"example\":false},"
                        + "                  \"email\":{\"type\":\"string\",\"example\":\"user@test.com\"}"
                        + "                }"
                        + "              }"
                        + "            }"
                        + "          }"
                        + "        }"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis).hasSize(1);
        JsonNode params = apis.get(0).get("parameters");
        assertThat(params.get("admin").asBoolean()).isFalse();
        assertThat(params.get("email").asText()).isEqualTo("user@test.com");
    }

    @Test
    void shouldHandleMultipleMethodsOnSamePath() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/items\":{"
                        + "    \"get\":{\"responses\":{}}," // no params -> empty params
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"properties\":{\"title\":{\"type\":\"string\",\"example\":\"X\"}}"
                        + "            }"
                        + "          }"
                        + "        }"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.size()).isEqualTo(2);
        assertThat(apis.get(0).get("method").asText()).isEqualTo("GET");
        assertThat(apis.get(1).get("method").asText()).isEqualTo("POST");
        assertThat(apis.get(1).get("parameters").get("title").asText()).isEqualTo("X");
    }

    @Test
    void shouldExtractEnumFirstValue() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/filter\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"status\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"enum\":[\"active\",\"inactive\"]}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("parameters").get("status").asText()).isEqualTo("active");
    }

    @Test
    void shouldExtractCommonParameters() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/items\":{"
                        + "    \"parameters\":["
                        + "      {\"name\":\"apiKey\",\"in\":\"header\",\"schema\":{\"type\":\"string\",\"example\":\"abc123\"}}"
                        + "    ],"
                        + "    \"get\":{}"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.size()).isEqualTo(1);
        assertThat(apis.get(0).get("parameters").get("apiKey").asText()).isEqualTo("abc123");
    }

    @Test
    void shouldHandleEmptyOrInvalidSpec() throws Exception {
        assertThat(extractor.extractAsNode("{\"paths\":{}}").size()).isZero();
        assertThat(extractor.extractAsNode("{}").size()).isZero();
    }

    @Test
    void shouldHandleNestedObjectProperties() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/data\":{"
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"properties\":{"
                        + "                \"config\":{"
                        + "                  \"type\":\"object\","
                        + "                  \"properties\":{"
                        + "                    \"debug\":{\"type\":\"boolean\",\"example\":true}"
                        + "                  }"
                        + "                }"
                        + "              }"
                        + "            }"
                        + "          }"
                        + "        }"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("parameters").get("config").get("debug").asBoolean()).isTrue();
    }

    @Test
    void shouldExtractArraySchema() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/tags\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"q\",\"in\":\"query\",\"schema\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"example\":\"test\"}}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode qValue = apis.get(0).get("parameters").get("q");
        assertThat(qValue.isArray()).isTrue();
        assertThat(qValue.get(0).asText()).isEqualTo("test");
    }

    @Test
    void shouldReturnCompactJsonString() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/ping\":{"
                        + "    \"get\":{}"
                        + "  }"
                        + "}"
                        + "}";

        String result = extractor.extract(spec);

        JsonNode parsed = mapper.readTree(result);
        assertThat(parsed.isArray()).isTrue();
        assertThat(parsed.get(0).get("path").asText()).isEqualTo("/ping");
    }

    @Test
    void shouldUseDefaultTypeValuesWhenNoExample() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"q\",\"in\":\"query\",\"schema\":{\"type\":\"string\"}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("parameters").get("q").asText()).isEqualTo("string");
    }

    @Test
    void shouldUseDefaultValueWhenProvided() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"default\":1}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("parameters").get("page").asInt()).isEqualTo(1);
    }
}
