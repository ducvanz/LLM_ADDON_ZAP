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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.util.HashSet;
import java.util.Iterator;
<<<<<<< HEAD
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
=======
import java.util.Set;
<<<<<<< HEAD
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.TreeSet;
=======
<<<<<<< HEAD
import java.util.TreeSet;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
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
 * Extracts a compact, LLM-friendly representation of API endpoints from an OpenAPI v2/v3 spec.
 *
 * <p>For each path/method combination this extractor produces a JSON object with {@code method},
 * {@code path} and optional {@code auth}, {@code params}, {@code requestBody} and {@code
 * responseBody} using compact type representations (e.g. {@code "string(email)"}, {@code
 * "string[enum:a,b]"}).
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
 * Extracts a compact, LLM-friendly representation of API endpoints from an OpenAPI v3 JSON spec.
 *
 * <p>For each path/method combination this extractor produces a JSON object with {@code path},
 * {@code method} and a flat {@code parameters} map (parameter name -&gt; example value). This
 * drastically reduces token usage compared to sending the raw OpenAPI spec to the LLM, while
 * preserving all the information the LLM needs to generate concrete HTTP requests.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 *
 * <p>Java port of {@code extractAPI.py}.
 */
public final class OpenApiExtractor {

    private static final Logger LOGGER = LogManager.getLogger(OpenApiExtractor.class);

    private static final Set<String> HTTP_METHODS = new HashSet<>();
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
<<<<<<< HEAD
    private static final Set<String> MEANINGFUL_FORMATS = new HashSet<>();
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    static {
        HTTP_METHODS.add("get");
        HTTP_METHODS.add("post");
        HTTP_METHODS.add("put");
        HTTP_METHODS.add("patch");
        HTTP_METHODS.add("delete");
        HTTP_METHODS.add("options");
        HTTP_METHODS.add("head");
        HTTP_METHODS.add("trace");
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

        MEANINGFUL_FORMATS.add("int32");
        MEANINGFUL_FORMATS.add("int64");
        MEANINGFUL_FORMATS.add("date");
        MEANINGFUL_FORMATS.add("date-time");
        MEANINGFUL_FORMATS.add("uuid");
        MEANINGFUL_FORMATS.add("email");
        MEANINGFUL_FORMATS.add("byte");
        MEANINGFUL_FORMATS.add("binary");
        MEANINGFUL_FORMATS.add("decimal");
        MEANINGFUL_FORMATS.add("float");
        MEANINGFUL_FORMATS.add("double");
        MEANINGFUL_FORMATS.add("password");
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

    private final ObjectMapper mapper = new ObjectMapper();

    /**
     * Parses the given OpenAPI JSON string and returns a compact array of API summaries.
     *
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
     * @return a JSON array string
=======
     * @param openApiJson the raw OpenAPI v3 JSON content
     * @return a JSON array string, e.g. {@code [{"path":"/users","method":"GET","parameters":{…}}]}
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
     * @throws IOException if the JSON cannot be parsed
     */
    public String extract(String openApiJson) throws IOException {
        JsonNode spec = mapper.readTree(openApiJson);
        ArrayNode apis = extractApis(spec);
        return mapper.writeValueAsString(apis);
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
    /** Extracts APIs and progressively compacts them to the requested estimated token budget. */
    public ContextBudgetReducer.Result extractForContext(String openApiJson, int budgetTokens)
            throws IOException {
        JsonNode spec = mapper.readTree(openApiJson);
        return ContextBudgetReducer.reduce(extractApis(spec), budgetTokens);
    }

<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Parses the given OpenAPI JSON string and returns the compact API summaries as a {@link
     * JsonNode}.
     *
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
<<<<<<< HEAD
     * @param openApiJson the raw OpenAPI JSON content
=======
     * @param openApiJson the raw OpenAPI v3 JSON content
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
     * @return a JSON array node
     * @throws IOException if the JSON cannot be parsed
     */
    public JsonNode extractAsNode(String openApiJson) throws IOException {
        JsonNode spec = mapper.readTree(openApiJson);
        return extractApis(spec);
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
    // -----------------------------------------------------------------------
    // Main extraction loop
    // -----------------------------------------------------------------------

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
    /**
     * Iterates all paths/methods in the spec and returns an array of extracted API entries.
     *
     * @param spec parsed OpenAPI root node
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
     * @return array of {@code {"method","path","auth?","params?","requestBody?","responseBody?"}}
     *     objects
     */
    public ArrayNode extractApis(JsonNode spec) {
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
     * @return array of {@code {"path","method","parameters"}} objects
     */
    public ArrayNode extractApis(JsonNode spec) {
        JsonNode components = spec.path("components");
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        JsonNode paths = spec.path("paths");
        ArrayNode apis = mapper.createArrayNode();

        if (!paths.isObject()) {
            return apis;
        }

        Iterator<String> pathNames = paths.fieldNames();
        while (pathNames.hasNext()) {
            String path = pathNames.next();
            JsonNode pathItem = paths.get(path);
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======
<<<<<<< HEAD
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
=======

            // Common parameters shared across all methods in this path
            JsonNode commonParameters = pathItem.path("parameters");
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

            Iterator<String> fieldNames = pathItem.fieldNames();
            while (fieldNames.hasNext()) {
                String method = fieldNames.next().toLowerCase();
                if (!HTTP_METHODS.contains(method)) {
                    continue;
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
                JsonNode operation = pathItem.get(method);
                if (operation == null || !operation.isObject()) {
                    continue;
                }

                ObjectNode apiEntry = mapper.createObjectNode();
                apiEntry.put("method", method.toUpperCase());
                apiEntry.put("path", path);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                String operationId = operation.path("operationId").asText();
                if (!operationId.isBlank()) apiEntry.put("operationId", operationId);
                String summary = operation.path("summary").asText();
                if (!summary.isBlank()) apiEntry.put("summary", summary);
                JsonNode tags = operation.path("tags");
                if (tags.isArray() && !tags.isEmpty()) {
                    apiEntry.set("tags", tags.deepCopy());
                }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

                ArrayNode auth = extractAuth(operation, pathItem, spec);
                if (auth != null && auth.size() > 0) {
                    apiEntry.set("auth", auth);
                }

                ArrayNode params = extractParameters(spec, operation, pathItem);
                if (params != null && params.size() > 0) {
                    apiEntry.set("params", params);
                }

                ObjectNode requestBody = extractRequestBody(spec, operation, pathItem);
                if (requestBody != null) {
                    apiEntry.set("requestBody", requestBody);
                }

                ArrayNode responseBody = extractResponseBody(spec, operation);
                if (responseBody != null && responseBody.size() > 0) {
                    apiEntry.set("responseBody", responseBody);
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
                JsonNode detail = pathItem.get(method);

                // Merge common + method-specific parameters
                ArrayNode mergedParams = mapper.createArrayNode();
                if (commonParameters.isArray()) {
                    for (JsonNode p : commonParameters) {
                        mergedParams.add(p);
                    }
                }
                JsonNode methodParams = detail.path("parameters");
                if (methodParams.isArray()) {
                    for (JsonNode p : methodParams) {
                        mergedParams.add(p);
                    }
                }

                ArrayNode parameters = extractParameters(mergedParams, components);
                ArrayNode bodyParameters =
                        extractRequestBodyParameters(detail.path("requestBody"), components);

                // Combine all parameters
                ObjectNode parametersMap = mapper.createObjectNode();
                for (JsonNode p : parameters) {
                    String name = p.path("name").asText(null);
                    if (name != null) {
                        parametersMap.set(name, p.get("example"));
                    }
                }
                for (JsonNode p : bodyParameters) {
                    String name = p.path("name").asText(null);
                    if (name != null) {
                        parametersMap.set(name, p.get("example"));
                    }
                }

                // If no input parameters, use response fields as reference
                if (parametersMap.isEmpty()) {
                    parametersMap = getSuccessResponseFields(detail.path("responses"), components);
                }

                ObjectNode apiEntry = mapper.createObjectNode();
                apiEntry.put("path", path);
                apiEntry.put("method", method.toUpperCase());
                apiEntry.set("parameters", parametersMap);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                apis.add(apiEntry);
            }
        }

        LOGGER.info("Extracted {} API endpoints from OpenAPI spec", apis.size());
        return apis;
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
    // -----------------------------------------------------------------------
    // $ref resolution against the full spec root
    // -----------------------------------------------------------------------

    /**
     * Resolves a {@code $ref} reference against the spec root node. Follows RFC 6901 JSON Pointer
     * encoding ({@code ~1} &rarr; {@code /}, {@code ~0} &rarr; {@code ~}).
     */
    private JsonNode resolveRef(JsonNode spec, JsonNode node) {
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
    /**
     * Gets an example value for a JSON schema node. Priority: example &gt; enum[0] &gt; default
     * &gt; type-based default.
     */
    public JsonNode getExampleForSchema(JsonNode schema, JsonNode components) {
        if (schema == null || schema.isNull() || schema.isMissingNode()) {
            return mapper.nullNode();
        }

        // Resolve $ref
        schema = resolveRef(schema, components);
        if (schema == null) {
            return mapper.nullNode();
        }

        if (schema.has("example")) {
            return schema.get("example");
        }

        if (schema.has("enum") && schema.get("enum").isArray() && schema.get("enum").size() > 0) {
            return schema.get("enum").get(0);
        }

        if (schema.has("default")) {
            return schema.get("default");
        }

        String type = schema.has("type") ? schema.get("type").asText() : null;

        // Object: build example from child properties
        if ("object".equals(type) || schema.has("properties")) {
            ObjectNode obj = mapper.createObjectNode();
            JsonNode props = schema.path("properties");
            if (props.isObject()) {
                Iterator<String> fieldNames = props.fieldNames();
                while (fieldNames.hasNext()) {
                    String propName = fieldNames.next();
                    obj.set(propName, getExampleForSchema(props.get(propName), components));
                }
            }
            return obj;
        }

        // Array: build example from item schema
        if ("array".equals(type) || schema.has("items")) {
            JsonNode itemExample = getExampleForSchema(schema.path("items"), components);
            ArrayNode arr = mapper.createArrayNode();
            if (!itemExample.isNull()) {
                arr.add(itemExample);
            }
            return arr;
        }

        // Type-based defaults
        if (type != null) {
            switch (type) {
                case "string":
                    return mapper.valueToTree("string");
                case "number":
                case "integer":
                    return mapper.valueToTree(0);
                case "boolean":
                    return mapper.valueToTree(true);
                default:
                    break;
            }
        }

        return mapper.nullNode();
    }

    /**
     * Extracts parameter metadata from the OpenAPI "parameters" array (path / query / header /
     * cookie).
     */
    public ArrayNode extractParameters(JsonNode parameters, JsonNode components) {
        ArrayNode result = mapper.createArrayNode();
        if (parameters == null || !parameters.isArray()) {
            return result;
        }

        for (JsonNode p : parameters) {
            JsonNode schema = p.path("schema");
            ObjectNode entry = mapper.createObjectNode();
            entry.set("name", p.get("name"));
            entry.set("in", p.get("in"));
            entry.put("required", p.path("required").asBoolean(false));
            entry.set("type", schema.path("type"));
            entry.put("description", p.path("description").asText(""));
            entry.set("example", getExampleForSchema(schema, components));
            result.add(entry);
        }
        return result;
    }

    /**
     * Extracts body parameter metadata from the OpenAPI "requestBody" object (typically
     * application/json).
     */
    public ArrayNode extractRequestBodyParameters(JsonNode requestBody, JsonNode components) {
        ArrayNode result = mapper.createArrayNode();
        if (requestBody == null || requestBody.isNull() || requestBody.isMissingNode()) {
            return result;
        }

        boolean requiredBody = requestBody.path("required").asBoolean(false);
        JsonNode content = requestBody.path("content");

        if (!content.isObject()) {
            return result;
        }

        Iterator<String> mediaTypes = content.fieldNames();
        while (mediaTypes.hasNext()) {
            String mediaType = mediaTypes.next();
            JsonNode mediaObj = content.get(mediaType);
            JsonNode schema = mediaObj.path("schema");

            schema = resolveRef(schema, components);
            if (schema == null) {
                continue;
            }

            JsonNode props = schema.path("properties");
            Set<String> requiredFields = new HashSet<>();
            JsonNode requiredNode = schema.path("required");
            if (requiredNode.isArray()) {
                for (JsonNode r : requiredNode) {
                    requiredFields.add(r.asText());
                }
            }

            if (props.isObject()) {
                Iterator<String> fieldNames = props.fieldNames();
                while (fieldNames.hasNext()) {
                    String name = fieldNames.next();
                    JsonNode propSchema = props.get(name);
                    ObjectNode entry = mapper.createObjectNode();
                    entry.put("name", name);
                    entry.put("in", "body");
                    entry.put("media_type", mediaType);
                    entry.put("required", requiredBody || requiredFields.contains(name));
                    entry.set("type", propSchema.path("type"));
                    entry.set("example", getExampleForSchema(propSchema, components));
                    result.add(entry);
                }
            }
        }
        return result;
    }

    /**
     * Extracts response examples for each status code, taking the first media type per response.
     */
    public ObjectNode extractResponseExamples(JsonNode responses, JsonNode components) {
        ObjectNode result = mapper.createObjectNode();
        if (responses == null || !responses.isObject()) {
            return result;
        }

        Iterator<String> statusCodes = responses.fieldNames();
        while (statusCodes.hasNext()) {
            String statusCode = statusCodes.next();
            JsonNode resp = responses.get(statusCode);
            JsonNode content = resp.path("content");

            if (content.isObject()) {
                Iterator<String> mediaTypes = content.fieldNames();
                if (mediaTypes.hasNext()) {
                    String mediaType = mediaTypes.next();
                    JsonNode mediaObj = content.get(mediaType);
                    JsonNode example;
                    if (mediaObj.has("example")) {
                        example = mediaObj.get("example");
                    } else {
                        example = getExampleForSchema(mediaObj.path("schema"), components);
                    }
                    ObjectNode entry = mapper.createObjectNode();
                    entry.put("description", resp.path("description").asText(""));
                    entry.put("media_type", mediaType);
                    entry.set("example", example);
                    result.set(statusCode, entry);
                }
            }
        }
        return result;
    }

    /**
     * Recursively flattens a response schema into a flat map of primitive field names to example
     * values. Used to derive "reference parameters" for GET endpoints that have no input but return
     * useful data.
     */
    public ObjectNode flattenResponseFields(JsonNode schema, JsonNode components) {
        ObjectNode result = mapper.createObjectNode();
        if (schema == null || schema.isNull() || schema.isMissingNode()) {
            return result;
        }

        schema = resolveRef(schema, components);
        if (schema == null) {
            return result;
        }

        String type = schema.has("type") ? schema.get("type").asText() : null;

        if ("array".equals(type) || schema.has("items")) {
            ObjectNode nested = flattenResponseFields(schema.path("items"), components);
            result.setAll(nested);
            return result;
        }

        if ("object".equals(type) || schema.has("properties")) {
            JsonNode props = schema.path("properties");
            if (props.isObject()) {
                Iterator<String> fieldNames = props.fieldNames();
                while (fieldNames.hasNext()) {
                    String name = fieldNames.next();
                    JsonNode propSchema = props.get(name);
                    String propType =
                            propSchema.has("type") ? propSchema.get("type").asText() : null;
                    if ("object".equals(propType)
                            || "array".equals(propType)
                            || propSchema.has("properties")
                            || propSchema.has("items")) {
                        ObjectNode nested = flattenResponseFields(propSchema, components);
                        result.setAll(nested);
                    } else {
                        result.set(name, getExampleForSchema(propSchema, components));
                    }
                }
            }
        }
        return result;
    }

    /** Gets flat example fields from the first successful (2xx) response found. */
    public ObjectNode getSuccessResponseFields(JsonNode responses, JsonNode components) {
        if (responses == null || !responses.isObject()) {
            return mapper.createObjectNode();
        }

        // Sort status codes to process 2xx first
        Iterator<String> statusCodes = responses.fieldNames();
        while (statusCodes.hasNext()) {
            String statusCode = statusCodes.next();
            if (!statusCode.startsWith("2")) {
                continue;
            }
            JsonNode resp = responses.get(statusCode);
            JsonNode content = resp.path("content");
            if (content.isObject()) {
                Iterator<String> mediaValues = content.fieldNames();
                while (mediaValues.hasNext()) {
                    JsonNode mediaObj = content.get(mediaValues.next());
                    JsonNode schema = mediaObj.path("schema");
                    if (schema != null && !schema.isNull() && !schema.isMissingNode()) {
                        return flattenResponseFields(schema, components);
                    }
                }
            }
        }
        return mapper.createObjectNode();
    }

    /**
     * Resolves a {@code $ref} reference against the components node. Returns the original node if
     * no {@code $ref} is present.
     */
    private JsonNode resolveRef(JsonNode node, JsonNode components) {
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (node == null || node.isNull() || node.isMissingNode()) {
            return node;
        }
        if (!node.has("$ref")) {
            return node;
        }
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
<<<<<<< HEAD
        if (spec == null || spec.isNull() || spec.isMissingNode()) {
=======
        if (components == null || components.isNull() || components.isMissingNode()) {
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return node;
        }

        String ref = node.get("$ref").asText();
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
        if (!ref.startsWith("#/")) {
            return node;
        }

        String[] parts = ref.substring(2).split("/");
        JsonNode current = spec;
        for (String part : parts) {
            String decoded = part.replace("~1", "/").replace("~0", "~");
            current = current.path(decoded);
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
        String[] parts = ref.replaceFirst("^#/", "").split("/");
        JsonNode current = components;
        for (int i = 1; i < parts.length; i++) {
            current = current.path(parts[i]);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            if (current == null || current.isNull() || current.isMissingNode()) {
                LOGGER.debug("Could not resolve $ref: {}", ref);
                return node;
            }
        }
        return current;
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

    // -----------------------------------------------------------------------
    // 1) simplify_schema - intermediate tree preserving readOnly / writeOnly
    // -----------------------------------------------------------------------

    /**
     * Builds an intermediate tree from an OpenAPI/Swagger schema. Objects produce {@code
     * {"type":"object","properties":{name:{"required","readOnly","writeOnly","node":<sub>}}}}.
     * Arrays produce {@code {"type":"array","items":<sub>}}. Leaf schemas carry {@code type},
     * optional {@code format}, {@code enum}, {@code readOnly} and {@code writeOnly}. Supports
     * {@code allOf} merging.
     */
    private JsonNode simplifySchema(JsonNode spec, JsonNode schema, int depth, Set<String> seen) {
        if (schema == null || schema.isNull() || schema.isMissingNode() || depth > 6) {
            return null;
        }

        if (schema.has("$ref")) {
            String ref = schema.get("$ref").asText();
            if (seen.contains(ref)) {
                return null;
            }
            JsonNode resolved = resolveRef(spec, schema);
            Set<String> newSeen = new HashSet<>(seen);
            newSeen.add(ref);
            return simplifySchema(spec, resolved, depth + 1, newSeen);
        }

        // allOf: merge properties from all sub-schemas
        JsonNode allOf = schema.path("allOf");
        if (allOf.isArray()) {
            ObjectNode mergedProps = mapper.createObjectNode();
            for (JsonNode sub : allOf) {
                JsonNode subNode = simplifySchema(spec, sub, depth + 1, seen);
                if (subNode != null && "object".equals(subNode.path("type").asText(null))) {
                    JsonNode subProps = subNode.path("properties");
                    if (subProps.isObject()) {
                        Iterator<String> names = subProps.fieldNames();
                        while (names.hasNext()) {
                            String name = names.next();
                            mergedProps.set(name, subProps.get(name));
                        }
                    }
                }
            }
            if (mergedProps.size() > 0) {
                ObjectNode result = mapper.createObjectNode();
                result.put("type", "object");
                result.set("properties", mergedProps);
                return result;
            }
            return null;
        }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // anyOf/oneOf: OpenAPI 3.1 / Pydantic's way of writing an optional field, e.g.
        // Optional[bool] -> {"anyOf":[{"type":"boolean"},{"type":"null"}]}. Dropping the "null"
        // branch and simplifying whatever is left keeps the field's real type (boolean, array,
        // object, $ref...) instead of falling back to "any" for every optional field in a spec -
        // which left probe bodies filling booleans/arrays/objects with a plain string and getting
        // every such write rejected (422), not just the one property actually under test. A true
        // union of several non-null types (rare) resolves to its first branch: a usable concrete
        // type matters more here than enumerating every alternative.
        JsonNode union = schema.has("anyOf") ? schema.path("anyOf") : schema.path("oneOf");
        if (union.isArray()) {
            for (JsonNode branch : union) {
                if ("null".equals(branch.path("type").asText(null))) {
                    continue;
                }
                JsonNode simplified = simplifySchema(spec, branch, depth + 1, seen);
                if (simplified != null) {
                    return simplified;
                }
            }
            return null;
        }

<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        String schemaType = schema.has("type") ? schema.get("type").asText(null) : null;

        if ("object".equals(schemaType) || schema.has("properties")) {
            JsonNode props = schema.path("properties");
            Set<String> required = new HashSet<>();
            JsonNode requiredNode = schema.path("required");
            if (requiredNode.isArray()) {
                for (JsonNode r : requiredNode) {
                    required.add(r.asText());
                }
            }

            ObjectNode result = mapper.createObjectNode();
            result.put("type", "object");
            ObjectNode properties = mapper.createObjectNode();
            if (props.isObject()) {
                Iterator<String> fieldNames = props.fieldNames();
                while (fieldNames.hasNext()) {
                    String name = fieldNames.next();
                    JsonNode subSchema = props.get(name);
                    if (subSchema == null || !subSchema.isObject()) {
                        subSchema = mapper.createObjectNode();
                    }

                    ObjectNode fieldMeta = mapper.createObjectNode();
                    fieldMeta.put("required", required.contains(name));
                    fieldMeta.put("readOnly", subSchema.path("readOnly").asBoolean(false));
                    fieldMeta.put("writeOnly", subSchema.path("writeOnly").asBoolean(false));
                    JsonNode subNode = simplifySchema(spec, subSchema, depth + 1, seen);
                    if (subNode != null) {
                        fieldMeta.set("node", subNode);
                    }
                    properties.set(name, fieldMeta);
                }
            }
            result.set("properties", properties);
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            // Pydantic/FastAPI extra='allow' (and any JSON Schema with additionalProperties:true)
            // means the endpoint accepts and keeps field names it never declared - a structural
            // Mass Assignment signal independent of whether a related response happens to echo one.
            JsonNode additional = schema.path("additionalProperties");
            if (additional.isBoolean() && additional.asBoolean()) {
                result.put("additionalProperties", true);
            }
<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return result;
        }

        if ("array".equals(schemaType) || schema.has("items")) {
            ObjectNode result = mapper.createObjectNode();
            result.put("type", "array");
            JsonNode itemsSchema = simplifySchema(spec, schema.path("items"), depth + 1, seen);
            if (itemsSchema != null) {
                result.set("items", itemsSchema);
            }
            return result;
        }

        ObjectNode result = mapper.createObjectNode();
        result.put("type", schemaType != null ? schemaType : "any");
        if (schema.has("format")) {
            result.put("format", schema.get("format").asText());
        }
        if (schema.has("enum") && schema.get("enum").isArray()) {
            result.set("enum", schema.get("enum"));
        }
        if (schema.path("readOnly").asBoolean(false)) {
            result.put("readOnly", true);
        }
        if (schema.path("writeOnly").asBoolean(false)) {
            result.put("writeOnly", true);
        }
        return result;
    }

    // -----------------------------------------------------------------------
    // 2) type_label - compact type string from simplified schema node
    // -----------------------------------------------------------------------

    /**
     * Returns a compact human-readable type label such as {@code "string(email)"}, {@code
     * "[string]"} or {@code "string[enum:a,b]"}.
     */
    private String typeLabel(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return "any";
        }
        String type = node.path("type").asText("any");
        if ("array".equals(type)) {
            return "[" + typeLabel(node.path("items")) + "]";
        }
        if ("object".equals(type)) {
            return "object";
        }
        StringBuilder label = new StringBuilder(type);
        String fmt = node.has("format") ? node.get("format").asText() : null;
        if (fmt != null && MEANINGFUL_FORMATS.contains(fmt)) {
            label.append("(").append(fmt).append(")");
        }
        JsonNode enumNode = node.path("enum");
        if (enumNode.isArray() && enumNode.size() > 0) {
            label.append("[enum:");
            int limit = Math.min(enumNode.size(), 8);
            for (int i = 0; i < limit; i++) {
                if (i > 0) {
                    label.append(",");
                }
                label.append(enumNode.get(i).asText());
            }
            label.append("]");
        }
        return label.toString();
    }

    // -----------------------------------------------------------------------
    // 3) flatten_fields - object tree -> flat dot-path field list
    // -----------------------------------------------------------------------

    /**
     * Flattens an intermediate object schema tree into a list of dot-path field entries. Each entry
     * carries {@code path}, {@code type} (via {@link #typeLabel}), {@code required}, {@code
     * readOnly} and {@code writeOnly}. Nested objects are recursed with {@code "."} separator;
     * arrays of objects are recursed with {@code "[]"} suffix.
     */
    private void flattenFields(
            JsonNode node, String prefix, int depth, int maxDepth, ArrayNode out) {
        if (node == null || node.isNull() || node.isMissingNode() || depth > maxDepth) {
            return;
        }
        if (!"object".equals(node.path("type").asText(null))) {
            return;
        }

        JsonNode properties = node.path("properties");
        if (!properties.isObject()) {
            return;
        }

        Iterator<String> names = properties.fieldNames();
        while (names.hasNext()) {
            String name = names.next();
            JsonNode meta = properties.get(name);
            JsonNode sub = meta.path("node");
            String path = prefix + name;

            if ("object".equals(sub.path("type").asText(null))) {
                flattenFields(sub, path + ".", depth + 1, maxDepth, out);
            } else if ("array".equals(sub.path("type").asText(null))
                    && sub.path("items").isObject()
                    && "object".equals(sub.path("items").path("type").asText(null))) {
                flattenFields(sub.get("items"), path + "[].", depth + 1, maxDepth, out);
                ObjectNode arrayEntry = mapper.createObjectNode();
                arrayEntry.put("path", path + "[]");
                arrayEntry.put("required", meta.path("required").asBoolean(false));
                arrayEntry.put("readOnly", meta.path("readOnly").asBoolean(false));
                arrayEntry.put("writeOnly", meta.path("writeOnly").asBoolean(false));
                arrayEntry.put("type", "array");
                out.add(arrayEntry);
            } else {
                ObjectNode entry = mapper.createObjectNode();
                entry.put("path", path);
                entry.put("required", meta.path("required").asBoolean(false));
                entry.put("readOnly", meta.path("readOnly").asBoolean(false));
                entry.put("writeOnly", meta.path("writeOnly").asBoolean(false));
                entry.put("type", typeLabel(sub));
                out.add(entry);
            }
        }
    }

    // -----------------------------------------------------------------------
    // 4) compact_field - strip false/empty keys for minimal output
    // -----------------------------------------------------------------------

    /**
     * Produces a compact field entry keeping only {@code path}, {@code type} and any truthy flags
     * ({@code required}, {@code readOnly}, {@code writeOnly}).
     */
    private ObjectNode compactField(JsonNode field) {
        ObjectNode compact = mapper.createObjectNode();
        compact.put("path", field.path("path").asText());
        compact.put("type", field.path("type").asText("any"));
        if (field.path("required").asBoolean(false)) {
            compact.put("required", true);
        }
        if (field.path("readOnly").asBoolean(false)) {
            compact.put("readOnly", true);
        }
        if (field.path("writeOnly").asBoolean(false)) {
            compact.put("writeOnly", true);
        }
        return compact;
    }

    // -----------------------------------------------------------------------
    // 5) typeFromExample + flatten_example - derive fields from example data
    // -----------------------------------------------------------------------

    private String typeFromExample(JsonNode value) {
        if (value.isBoolean()) {
            return "boolean";
        }
        if (value.isInt() || value.isLong()) {
            return "integer";
        }
        if (value.isFloat() || value.isDouble()) {
            return "number";
        }
        if (value.isTextual()) {
            return "string";
        }
        if (value.isArray()) {
            return "array";
        }
        if (value.isObject()) {
            return "object";
        }
        return "any";
    }

    /**
     * Flattens an example JSON value into dot-path entries (fallback when the spec has no schema).
     */
    private void flattenExample(
            JsonNode example, String prefix, int depth, int maxDepth, ArrayNode out) {
        if (example == null || example.isNull() || example.isMissingNode() || depth > maxDepth) {
            return;
        }
        if (!example.isObject()) {
            return;
        }

        Iterator<String> keys = example.fieldNames();
        while (keys.hasNext()) {
            String key = keys.next();
            JsonNode val = example.get(key);
            String path = prefix + key;

            if (val.isObject()) {
                flattenExample(val, path + ".", depth + 1, maxDepth, out);
            } else if (val.isArray() && val.size() > 0 && val.get(0).isObject()) {
                flattenExample(val.get(0), path + "[].", depth + 1, maxDepth, out);
            } else {
                ObjectNode entry = mapper.createObjectNode();
                entry.put("path", path);
                entry.put("type", typeFromExample(val));
                out.add(entry);
            }
        }
    }

    // -----------------------------------------------------------------------
    // 6) build_body_fields - merge schema + example, return {fields, src?}
    // -----------------------------------------------------------------------

    private ObjectNode buildBodyFields(JsonNode spec, JsonNode mediaObj) {
        JsonNode rawSchema = mediaObj.path("schema");
        if (rawSchema != null && !rawSchema.isNull() && !rawSchema.isMissingNode()) {
            JsonNode simplified = simplifySchema(spec, rawSchema, 0, new HashSet<>());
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
            // A list endpoint (array of objects, e.g. GET /users -> [User]) is flattened from its
            // element so the collection still exposes the resource fields. Without this, list
            // responses carry no fields and later stages cannot use them as read-back endpoints.
            JsonNode schemaToFlatten = simplified;
            if (simplified != null && "array".equals(simplified.path("type").asText(null))) {
                JsonNode items = simplified.path("items");
                schemaToFlatten =
                        items.isObject() && "object".equals(items.path("type").asText(null))
                                ? items
                                : null;
            }
            if (schemaToFlatten != null
                    && "object".equals(schemaToFlatten.path("type").asText(null))) {
                ArrayNode fields = mapper.createArrayNode();
                flattenFields(schemaToFlatten, "", 0, 4, fields);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            if (simplified != null && "object".equals(simplified.path("type").asText(null))) {
                ArrayNode fields = mapper.createArrayNode();
                flattenFields(simplified, "", 0, 4, fields);
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (fields.size() > 0) {
                    ArrayNode compacted = mapper.createArrayNode();
                    for (JsonNode f : fields) {
                        compacted.add(compactField(f));
                    }
                    ObjectNode result = mapper.createObjectNode();
                    result.set("fields", compacted);
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                    if (schemaToFlatten.path("additionalProperties").asBoolean(false)) {
                        result.put("additionalProperties", true);
                    }
                    return result;
                }
            } else if (simplified != null) {
                // Non-object, non-object-array schema at top level -> skip example fallback
<<<<<<< HEAD
=======
=======
                    return result;
                }
            } else if (simplified != null) {
<<<<<<< HEAD
                // Non-object, non-object-array schema at top level -> skip example fallback
=======
<<<<<<< HEAD
                // Non-object, non-object-array schema at top level -> skip example fallback
=======
                // Non-object schema at top level -> skip example fallback
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                return null;
            }
        }

        // Fallback to example
        JsonNode example = mediaObj.path("example");
        if (example == null || example.isNull() || example.isMissingNode()) {
            JsonNode examples = mediaObj.path("examples");
            if (examples.isObject()) {
                Iterator<String> exNames = examples.fieldNames();
                if (exNames.hasNext()) {
                    JsonNode first = examples.get(exNames.next());
                    example = first.isObject() ? first.path("value") : first;
                }
            }
        }

        if (example != null && !example.isNull() && !example.isMissingNode()) {
            ArrayNode fields = mapper.createArrayNode();
            flattenExample(example, "", 0, 4, fields);
            if (fields.size() > 0) {
                ObjectNode result = mapper.createObjectNode();
                result.set("fields", fields);
                result.put("src", "example");
                return result;
            }
        }

        return null;
    }

    // -----------------------------------------------------------------------
    // 7) extract_parameters - path/query/header params (not body)
    // -----------------------------------------------------------------------

    /**
     * Extracts parameter metadata from the merged path-level and operation-level parameters
     * (excluding Swagger 2.0 {@code in:body} parameters). Each entry contains {@code name}, {@code
     * in}, optional {@code required} and compact {@code type}.
     */
    public ArrayNode extractParameters(JsonNode spec, JsonNode operation, JsonNode pathItem) {
        ArrayNode result = mapper.createArrayNode();

        ArrayNode allParams = mapper.createArrayNode();
        JsonNode pathParams = pathItem.path("parameters");
        if (pathParams.isArray()) {
            for (JsonNode p : pathParams) {
                allParams.add(p);
            }
        }
        JsonNode opParams = operation.path("parameters");
        if (opParams.isArray()) {
            for (JsonNode p : opParams) {
                allParams.add(p);
            }
        }

        for (JsonNode p : allParams) {
            if (p.has("$ref")) {
                p = resolveRef(spec, p);
            }
            String in = p.path("in").asText();
            if ("body".equals(in)) {
                continue;
            }

            ObjectNode entry = mapper.createObjectNode();
            entry.put("name", p.path("name").asText());
            entry.put("in", in);
            if (p.path("required").asBoolean(false)) {
                entry.put("required", true);
            }

            if (p.has("type")) {
                ObjectNode fakeSchema = mapper.createObjectNode();
                fakeSchema.put("type", p.get("type").asText());
                if (p.has("format")) {
                    fakeSchema.put("format", p.get("format").asText());
                }
                if (p.has("enum")) {
                    fakeSchema.set("enum", p.get("enum"));
                }
                entry.put("type", typeLabel(fakeSchema));
            } else if (p.has("schema")) {
                JsonNode simplified = simplifySchema(spec, p.get("schema"), 0, new HashSet<>());
                entry.put("type", typeLabel(simplified));
            }

            String desc = p.path("description").asText(null);
            if (desc != null && !desc.isEmpty()) {
                entry.put("description", desc);
            }

            result.add(entry);
        }

        return result;
    }

    // -----------------------------------------------------------------------
    // 8) extract_request_body - Swagger2 in:body + OpenAPI3 requestBody
    // -----------------------------------------------------------------------

    /**
     * Extracts the request body, handling both Swagger 2.0 ({@code in:body} parameters) and OpenAPI
     * 3.x ({@code requestBody}). Returns an object with {@code fields} (flat array), optional
     * {@code required}, {@code mediaType} and {@code src}.
     */
    public ObjectNode extractRequestBody(JsonNode spec, JsonNode operation, JsonNode pathItem) {
        // Swagger 2.0: check for in:body parameters first
        ArrayNode allParams = mapper.createArrayNode();
        JsonNode pathParams = pathItem.path("parameters");
        if (pathParams.isArray()) {
            for (JsonNode p : pathParams) {
                allParams.add(p);
            }
        }
        JsonNode opParams = operation.path("parameters");
        if (opParams.isArray()) {
            for (JsonNode p : opParams) {
                allParams.add(p);
            }
        }

        for (JsonNode p : allParams) {
            if (p.has("$ref")) {
                p = resolveRef(spec, p);
            }
            if ("body".equals(p.path("in").asText())) {
                ObjectNode fakeMedia = mapper.createObjectNode();
                JsonNode bodySchema = p.path("schema");
                fakeMedia.set(
                        "schema",
                        bodySchema.isMissingNode() ? mapper.createObjectNode() : bodySchema);
                return buildBodyFields(spec, fakeMedia);
            }
        }

        // OpenAPI 3.x: requestBody
        JsonNode requestBody = operation.path("requestBody");
        if (requestBody.isNull() || requestBody.isMissingNode()) {
            return null;
        }
        if (requestBody.has("$ref")) {
            requestBody = resolveRef(spec, requestBody);
        }

        boolean requiredBody = requestBody.path("required").asBoolean(false);
        JsonNode content = requestBody.path("content");
        if (!content.isObject()) {
            return null;
        }

        boolean hasMultipleTypes = content.size() > 1;
        Iterator<String> mediaTypes = content.fieldNames();
        while (mediaTypes.hasNext()) {
            String mediaType = mediaTypes.next();
            JsonNode mediaObj = content.get(mediaType);
            ObjectNode bodyFields = buildBodyFields(spec, mediaObj);
            if (bodyFields == null) {
                continue;
            }
            if (requiredBody) {
                bodyFields.put("required", true);
            }
<<<<<<< HEAD
            if (hasMultipleTypes || !mediaType.toLowerCase(Locale.ROOT).contains("json")) {
=======
<<<<<<< HEAD
            if (hasMultipleTypes || !mediaType.toLowerCase(Locale.ROOT).contains("json")) {
=======
            if (hasMultipleTypes) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                bodyFields.put("mediaType", mediaType);
            }
            return bodyFields;
        }

        return null;
    }

    // -----------------------------------------------------------------------
    // 9) extract_response_body - only 2xx, array of {status, fields}
    // -----------------------------------------------------------------------

    /**
     * Extracts response body fields for all 2xx status codes. Each entry is {@code {"status":"200",
     * "fields":[...]}}. Non-2xx and bodyless responses are skipped.
     */
    public ArrayNode extractResponseBody(JsonNode spec, JsonNode operation) {
        ArrayNode result = mapper.createArrayNode();
        JsonNode responses = operation.path("responses");
        if (!responses.isObject()) {
            return result;
        }

        Iterator<String> statusCodes = responses.fieldNames();
        while (statusCodes.hasNext()) {
            String status = statusCodes.next();
            if (!status.startsWith("2")) {
                continue;
            }

            JsonNode resp = responses.get(status);
            if (resp.has("$ref")) {
                resp = resolveRef(spec, resp);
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
            // Swagger 2.0 puts the schema directly on the response; OpenAPI 3.x nests it under
            // content/<mediaType>/schema. Normalise both into the same {schema:...} shape so a
            // single buildBodyFields call handles either spec version.
            JsonNode content = resp.path("content");
            if (content.isObject()) {
                Iterator<String> mediaIter = content.fieldNames();
                while (mediaIter.hasNext()) {
                    JsonNode mediaObj = content.get(mediaIter.next());
                    ObjectNode bodyFields = buildBodyFields(spec, mediaObj);
                    if (bodyFields != null) {
                        ObjectNode entry = mapper.createObjectNode();
                        entry.put("status", status);
                        entry.set("fields", bodyFields.path("fields"));
                        result.add(entry);
                        break; // one representative media type per status is enough
                    }
                }
            } else if (resp.has("schema")) {
                ObjectNode fakeMedia = mapper.createObjectNode();
                fakeMedia.set("schema", resp.path("schema"));
                ObjectNode bodyFields = buildBodyFields(spec, fakeMedia);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            JsonNode content = resp.path("content");
            if (!content.isObject()) {
                continue;
            }

            Iterator<String> mediaIter = content.fieldNames();
            while (mediaIter.hasNext()) {
                JsonNode mediaObj = content.get(mediaIter.next());
                ObjectNode bodyFields = buildBodyFields(spec, mediaObj);
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (bodyFields != null) {
                    ObjectNode entry = mapper.createObjectNode();
                    entry.put("status", status);
                    entry.set("fields", bodyFields.path("fields"));
                    result.add(entry);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
                    break; // one representative media type per status is enough
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                }
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------
    // 10) extract_auth - security scheme names applying to operation
    // -----------------------------------------------------------------------

    /**
     * Returns the sorted names of security schemes that apply to the given operation (checking
     * operation-level, then path-level, then spec-level {@code security}). Returns {@code null}
     * when no schemes apply.
     */
    public ArrayNode extractAuth(JsonNode operation, JsonNode pathItem, JsonNode spec) {
        JsonNode sec = null;
        if (operation.has("security")) {
            sec = operation.get("security");
        } else if (pathItem.has("security")) {
            sec = pathItem.get("security");
        } else if (spec.has("security")) {
            sec = spec.get("security");
        }

        if (sec == null || !sec.isArray() || sec.size() == 0) {
            return null;
        }

        Set<String> names = new TreeSet<>();
        for (JsonNode item : sec) {
            if (item.isObject()) {
                Iterator<String> keys = item.fieldNames();
                while (keys.hasNext()) {
                    names.add(keys.next());
                }
            }
        }

        if (names.isEmpty()) {
            return null;
        }

        ArrayNode result = mapper.createArrayNode();
        for (String name : names) {
            result.add(name);
        }
        return result;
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
