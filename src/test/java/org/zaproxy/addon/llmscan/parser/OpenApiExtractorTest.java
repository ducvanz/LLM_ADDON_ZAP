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

    // Chức năng: Cập nhật giá trị Up.
    @BeforeEach
    void setUp() {
        extractor = new OpenApiExtractor();
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractFieldsFromArrayResponse.
    @Test
    void shouldExtractFieldsFromArrayResponse() throws Exception {
        String spec =
                """
                {
                  "openapi": "3.0.0",
                  "paths": {
                    "/users": {
                      "get": {
                        "responses": {
                          "200": {
                            "content": {
                              "application/json": {
                                "schema": {
                                  "type": "array",
                                  "items": {
                                    "type": "object",
                                    "properties": {
                                      "id": {"type": "integer"},
                                      "role": {"type": "string"}
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """;

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode fields = apis.get(0).get("responseBody").get(0).get("fields");
        assertThat(fields).isNotNull();
        java.util.List<String> names = new java.util.ArrayList<>();
        fields.forEach(f -> names.add(f.get("path").asText()));
        assertThat(names).contains("id", "role");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractSimpleGetEndpoint.
    @Test
    void shouldExtractSimpleGetEndpoint() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/users\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\"}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.isArray()).isTrue();
        assertThat(apis.size()).isEqualTo(1);
        assertThat(apis.get(0).get("method").asText()).isEqualTo("GET");
        assertThat(apis.get(0).get("path").asText()).isEqualTo("/users");
        JsonNode params = apis.get(0).get("params");
        assertThat(params).isNotNull();
        assertThat(params.size()).isEqualTo(1);
        assertThat(params.get(0).get("name").asText()).isEqualTo("limit");
        assertThat(params.get(0).get("in").asText()).isEqualTo("query");
        assertThat(params.get(0).get("type").asText()).isEqualTo("integer");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractPostEndpointWithBody.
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
                        + "                \"name\":{\"type\":\"string\"},"
                        + "                \"email\":{\"type\":\"string\",\"format\":\"email\"}"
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
        JsonNode body = apis.get(0).get("requestBody");
        assertThat(body).isNotNull();
        assertThat(body.get("required").asBoolean()).isTrue();
        JsonNode fields = body.get("fields");
        assertThat(fields).isNotNull();
        assertThat(fields.isArray()).isTrue();
        assertThat(fields.size()).isEqualTo(2);
        assertThat(fields.get(0).get("path").asText()).isEqualTo("name");
        assertThat(fields.get(0).get("type").asText()).isEqualTo("string");
        assertThat(fields.get(1).get("path").asText()).isEqualTo("email");
        assertThat(fields.get(1).get("type").asText()).isEqualTo("string(email)");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveRefAndExtract.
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
                        + "        \"id\":{\"type\":\"integer\"},"
                        + "        \"name\":{\"type\":\"string\"}"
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
        JsonNode params = apis.get(0).get("params");
        assertThat(params).isNotNull();
        assertThat(params.get(0).get("name").asText()).isEqualTo("id");
        assertThat(params.get(0).get("type").asText()).isEqualTo("integer");
        assertThat(params.get(0).get("required").asBoolean()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldUseResponseFieldsForParameterlessGet.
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
                        + "                  \"admin\":{\"type\":\"boolean\"},"
                        + "                  \"email\":{\"type\":\"string\"}"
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
        JsonNode responseBody = apis.get(0).get("responseBody");
        assertThat(responseBody).isNotNull();
        assertThat(responseBody.isArray()).isTrue();
        assertThat(responseBody.size()).isEqualTo(1);
        assertThat(responseBody.get(0).get("status").asText()).isEqualTo("200");
        JsonNode fields200 = responseBody.get(0).get("fields");
        assertThat(fields200).isNotNull();
        assertThat(fields200.size()).isEqualTo(2);
        assertThat(fields200.get(0).get("path").asText()).isEqualTo("admin");
        assertThat(fields200.get(0).get("type").asText()).isEqualTo("boolean");
        assertThat(fields200.get(1).get("path").asText()).isEqualTo("email");
        assertThat(fields200.get(1).get("type").asText()).isEqualTo("string");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleMultipleMethodsOnSamePath.
    @Test
    void shouldHandleMultipleMethodsOnSamePath() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/items\":{"
                        + "    \"get\":{\"responses\":{}}," // no params -> no params array
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"properties\":{\"title\":{\"type\":\"string\"}}"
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
        JsonNode fields = apis.get(1).get("requestBody").get("fields");
        assertThat(fields.isArray()).isTrue();
        assertThat(fields.size()).isEqualTo(1);
        assertThat(fields.get(0).get("path").asText()).isEqualTo("title");
        assertThat(fields.get(0).get("type").asText()).isEqualTo("string");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractEnumInTypeString.
    @Test
    void shouldExtractEnumInTypeString() throws Exception {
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

        assertThat(apis.get(0).get("params").get(0).get("type").asText())
                .isEqualTo("string[enum:active,inactive]");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractCommonParameters.
    @Test
    void shouldExtractCommonParameters() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/items\":{"
                        + "    \"parameters\":["
                        + "      {\"name\":\"apiKey\",\"in\":\"header\",\"required\":true,\"schema\":{\"type\":\"string\"}}"
                        + "    ],"
                        + "    \"get\":{}"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.size()).isEqualTo(1);
        JsonNode params = apis.get(0).get("params");
        assertThat(params).isNotNull();
        assertThat(params.size()).isEqualTo(1);
        assertThat(params.get(0).get("name").asText()).isEqualTo("apiKey");
        assertThat(params.get(0).get("in").asText()).isEqualTo("header");
        assertThat(params.get(0).get("type").asText()).isEqualTo("string");
        assertThat(params.get(0).get("required").asBoolean()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleEmptyOrInvalidSpec.
    @Test
    void shouldHandleEmptyOrInvalidSpec() throws Exception {
        assertThat(extractor.extractAsNode("{\"paths\":{}}").size()).isZero();
        assertThat(extractor.extractAsNode("{}").size()).isZero();
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleNestedObjectProperties.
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
                        + "                    \"debug\":{\"type\":\"boolean\"}"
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

        JsonNode fields = apis.get(0).get("requestBody").get("fields");
        assertThat(fields.isArray()).isTrue();
        assertThat(fields.size()).isEqualTo(1);
        assertThat(fields.get(0).get("path").asText()).isEqualTo("config.debug");
        assertThat(fields.get(0).get("type").asText()).isEqualTo("boolean");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractArraySchema.
    @Test
    void shouldExtractArraySchema() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/tags\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"q\",\"in\":\"query\",\"schema\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode typeValue = apis.get(0).get("params").get(0).get("type");
        assertThat(typeValue.asText()).isEqualTo("[string]");
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnCompactJsonString.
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
        assertThat(parsed.get(0).get("method").asText()).isEqualTo("GET");
    }

    // Chức năng: Kiểm tra điều kiện shouldUseCompactTypeWhenNoExample.
    @Test
    void shouldUseCompactTypeWhenNoExample() throws Exception {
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

        assertThat(apis.get(0).get("params").get(0).get("type").asText()).isEqualTo("string");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractDescriptionFromParam.
    @Test
    void shouldExtractDescriptionFromParam() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"q\",\"in\":\"query\",\"description\":\"Search query\",\"schema\":{\"type\":\"string\"}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("params").get(0).get("description").asText())
                .isEqualTo("Search query");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractMeaningfulFormat.
    @Test
    void shouldExtractMeaningfulFormat() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"get\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"id\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).get("params").get(0).get("type").asText()).isEqualTo("string(uuid)");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractRequiredBodyFieldAsFlag.
    @Test
    void shouldExtractRequiredBodyFieldAsFlag() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/users\":{"
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"required\":[\"name\"],"
                        + "              \"properties\":{"
                        + "                \"name\":{\"type\":\"string\"},"
                        + "                \"bio\":{\"type\":\"string\"}"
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

        JsonNode fields = apis.get(0).get("requestBody").get("fields");
        assertThat(fields.isArray()).isTrue();
        assertThat(fields.size()).isEqualTo(2);

        JsonNode nameField = fields.get(0);
        assertThat(nameField.get("path").asText()).isEqualTo("name");
        assertThat(nameField.get("type").asText()).isEqualTo("string");
        assertThat(nameField.path("required").asBoolean(false)).isTrue();

        JsonNode bioField = fields.get(1);
        assertThat(bioField.get("path").asText()).isEqualTo("bio");
        assertThat(bioField.get("type").asText()).isEqualTo("string");
        assertThat(bioField.path("required").asBoolean(false)).isFalse();
        assertThat(bioField.has("required")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotIncludeNon2xxInResponseBody.
    @Test
    void shouldNotIncludeNon2xxInResponseBody() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"delete\":{"
                        + "      \"responses\":{"
                        + "        \"204\":{\"description\":\"No content\"},"
                        + "        \"404\":{\"description\":\"Not found\"}"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).has("responseBody")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleSwagger2BodyParam.
    @Test
    void shouldHandleSwagger2BodyParam() throws Exception {
        String spec =
                "{"
                        + "\"swagger\":\"2.0\","
                        + "\"paths\":{"
                        + "  \"/users\":{"
                        + "    \"post\":{"
                        + "      \"parameters\":["
                        + "        {\"name\":\"body\",\"in\":\"body\",\"schema\":{"
                        + "          \"type\":\"object\","
                        + "          \"properties\":{"
                        + "            \"name\":{\"type\":\"string\"}"
                        + "          }"
                        + "        }}"
                        + "      ]"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis).hasSize(1);
        assertThat(apis.get(0).get("method").asText()).isEqualTo("POST");
        JsonNode body = apis.get(0).get("requestBody");
        assertThat(body).isNotNull();
        assertThat(body.get("fields").isArray()).isTrue();
        assertThat(body.get("fields").size()).isEqualTo(1);
        assertThat(body.get("fields").get(0).get("path").asText()).isEqualTo("name");
        assertThat(body.get("fields").get(0).get("type").asText()).isEqualTo("string");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleSwagger2ResponseSchema.
    @Test
    void shouldHandleSwagger2ResponseSchema() throws Exception {
        // Swagger 2.0 puts the schema directly on the response, not under content/<mediaType>
        // (OpenAPI 3.x shape); this must still be flattened into responseBody fields.
        String spec =
                """
                {
                  "swagger": "2.0",
                  "paths": {
                    "/users": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "schema": {
                              "type": "object",
                              "properties": {
                                "id": {"type": "integer"},
                                "role": {"type": "string"}
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """;

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode fields = apis.get(0).get("responseBody").get(0).get("fields");
        assertThat(fields).isNotNull();
        java.util.List<String> names = new java.util.ArrayList<>();
        fields.forEach(f -> names.add(f.get("path").asText()));
        assertThat(names).containsExactlyInAnyOrder("id", "role");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleSwagger2ArrayResponseSchema.
    @Test
    void shouldHandleSwagger2ArrayResponseSchema() throws Exception {
        String spec =
                """
                {
                  "swagger": "2.0",
                  "paths": {
                    "/users": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "schema": {
                              "type": "array",
                              "items": {
                                "type": "object",
                                "properties": {"role": {"type": "string"}}
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """;

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode fields = apis.get(0).get("responseBody").get(0).get("fields");
        assertThat(fields).isNotNull();
        assertThat(fields.get(0).get("path").asText()).isEqualTo("role");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractAuthFromOperation.
    @Test
    void shouldExtractAuthFromOperation() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"security\":[{\"apiKey\":[],\"oauth2\":[]}],"
                        + "\"paths\":{"
                        + "  \"/secure\":{"
                        + "    \"get\":{"
                        + "      \"security\":[{\"bearerAuth\":[]}],"
                        + "      \"responses\":{\"200\":{\"description\":\"OK\"}}"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode auth = apis.get(0).get("auth");
        assertThat(auth).isNotNull();
        assertThat(auth.isArray()).isTrue();
        assertThat(auth.size()).isEqualTo(1);
        assertThat(auth.get(0).asText()).isEqualTo("bearerAuth");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractAuthFromSpecLevel.
    @Test
    void shouldExtractAuthFromSpecLevel() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"security\":[{\"apiKey\":[]}],"
                        + "\"paths\":{"
                        + "  \"/data\":{"
                        + "    \"get\":{"
                        + "      \"responses\":{\"200\":{\"description\":\"OK\"}}"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode auth = apis.get(0).get("auth");
        assertThat(auth).isNotNull();
        assertThat(auth.size()).isEqualTo(1);
        assertThat(auth.get(0).asText()).isEqualTo("apiKey");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotIncludeAuthWhenNoneDefined.
    @Test
    void shouldNotIncludeAuthWhenNoneDefined() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/open\":{"
                        + "    \"get\":{"
                        + "      \"responses\":{\"200\":{\"description\":\"OK\"}}"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        assertThat(apis.get(0).has("auth")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldSupportAllOfSchema.
    @Test
    void shouldSupportAllOfSchema() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/merge\":{"
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"allOf\":["
                        + "                {\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"}}},"
                        + "                {\"type\":\"object\",\"properties\":{\"email\":{\"type\":\"string\",\"format\":\"email\"}}}"
                        + "              ]"
                        + "            }"
                        + "          }"
                        + "        }"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode fields = apis.get(0).get("requestBody").get("fields");
        assertThat(fields.isArray()).isTrue();
        assertThat(fields.size()).isEqualTo(2);
        assertThat(fields.get(0).get("path").asText()).isEqualTo("name");
        assertThat(fields.get(0).get("type").asText()).isEqualTo("string");
        assertThat(fields.get(1).get("path").asText()).isEqualTo("email");
        assertThat(fields.get(1).get("type").asText()).isEqualTo("string(email)");
    }

    // Chức năng: Kiểm tra điều kiện shouldPreserveReadOnlyAndWriteOnly.
    @Test
    void shouldPreserveReadOnlyAndWriteOnly() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/user\":{"
                        + "    \"post\":{"
                        + "      \"requestBody\":{"
                        + "        \"content\":{"
                        + "          \"application/json\":{"
                        + "            \"schema\":{"
                        + "              \"type\":\"object\","
                        + "              \"properties\":{"
                        + "                \"id\":{\"type\":\"integer\",\"readOnly\":true},"
                        + "                \"password\":{\"type\":\"string\",\"writeOnly\":true},"
                        + "                \"name\":{\"type\":\"string\"}"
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

        JsonNode fields = apis.get(0).get("requestBody").get("fields");
        assertThat(fields.size()).isEqualTo(3);

        JsonNode idField = fields.get(0);
        assertThat(idField.get("path").asText()).isEqualTo("id");
        assertThat(idField.path("readOnly").asBoolean(false)).isTrue();
        assertThat(idField.path("writeOnly").asBoolean(false)).isFalse();

        JsonNode pwField = fields.get(1);
        assertThat(pwField.get("path").asText()).isEqualTo("password");
        assertThat(pwField.path("readOnly").asBoolean(false)).isFalse();
        assertThat(pwField.path("writeOnly").asBoolean(false)).isTrue();

        JsonNode nameField = fields.get(2);
        assertThat(nameField.get("path").asText()).isEqualTo("name");
        assertThat(nameField.path("readOnly").asBoolean(false)).isFalse();
        assertThat(nameField.has("readOnly")).isFalse();
        assertThat(nameField.path("writeOnly").asBoolean(false)).isFalse();
        assertThat(nameField.has("writeOnly")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldOnlyInclude2xxResponses.
    @Test
    void shouldOnlyInclude2xxResponses() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"paths\":{"
                        + "  \"/multi\":{"
                        + "    \"post\":{"
                        + "      \"responses\":{"
                        + "        \"200\":{"
                        + "          \"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"ok\":{\"type\":\"boolean\"}}}}}"
                        + "        },"
                        + "        \"201\":{"
                        + "          \"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}}}}}"
                        + "        },"
                        + "        \"400\":{\"description\":\"Bad request\"},"
                        + "        \"500\":{\"description\":\"Server error\"}"
                        + "      }"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode responseBody = apis.get(0).get("responseBody");
        assertThat(responseBody).isNotNull();
        assertThat(responseBody.size()).isEqualTo(2);
        assertThat(responseBody.get(0).get("status").asText()).isEqualTo("200");
        assertThat(responseBody.get(1).get("status").asText()).isEqualTo("201");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractAuthSortedAlphabetically.
    @Test
    void shouldExtractAuthSortedAlphabetically() throws Exception {
        String spec =
                "{"
                        + "\"openapi\":\"3.0.0\","
                        + "\"security\":[{\"oauth2\":[],\"apiKey\":[],\"basic\":[]}],"
                        + "\"paths\":{"
                        + "  \"/test\":{"
                        + "    \"get\":{"
                        + "      \"responses\":{\"200\":{\"description\":\"OK\"}}"
                        + "    }"
                        + "  }"
                        + "}"
                        + "}";

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode auth = apis.get(0).get("auth");
        assertThat(auth).isNotNull();
        assertThat(auth.size()).isEqualTo(3);
        assertThat(auth.get(0).asText()).isEqualTo("apiKey");
        assertThat(auth.get(1).asText()).isEqualTo("basic");
        assertThat(auth.get(2).asText()).isEqualTo("oauth2");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveAnyOfOptionalFieldsToTheirRealType.
    @Test
    void shouldResolveAnyOfOptionalFieldsToTheirRealType() throws Exception {
        // Pydantic/FastAPI's way of writing Optional[bool] etc. in OpenAPI 3.1.
        String spec =
                """
                {
                  "openapi": "3.1.0",
                  "paths": {
                    "/channels": {
                      "post": {
                        "requestBody": {
                          "content": {
                            "application/json": {
                              "schema": {
                                "type": "object",
                                "properties": {
                                  "is_private": {"anyOf": [{"type": "boolean"}, {"type": "null"}]},
                                  "tags": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
                                  "name": {"anyOf": [{"type": "string"}, {"type": "null"}]}
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """;

        JsonNode apis = extractor.extractAsNode(spec);

        JsonNode fields = apis.get(0).get("requestBody").get("fields");
        java.util.Map<String, String> types = new java.util.HashMap<>();
        fields.forEach(f -> types.put(f.get("path").asText(), f.get("type").asText()));
        assertThat(types).containsEntry("is_private", "boolean").containsEntry("name", "string");
        assertThat(types.get("tags")).startsWith("[string");
    }
}
