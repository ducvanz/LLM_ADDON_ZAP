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
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Extracts a compact, LLM-friendly representation of API endpoints from an OpenAPI v3 JSON spec.
 *
 * <p>For each path/method combination this extractor produces a JSON object with {@code path},
 * {@code method} and a flat {@code parameters} map (parameter name -&gt; example value). This
 * drastically reduces token usage compared to sending the raw OpenAPI spec to the LLM, while
 * preserving all the information the LLM needs to generate concrete HTTP requests.
 *
 * <p>Java port of {@code extractAPI.py}.
 */
public final class OpenApiExtractor {

    private static final Logger LOGGER = LogManager.getLogger(OpenApiExtractor.class);

    private static final Set<String> HTTP_METHODS = new HashSet<>();

    static {
        HTTP_METHODS.add("get");
        HTTP_METHODS.add("post");
        HTTP_METHODS.add("put");
        HTTP_METHODS.add("patch");
        HTTP_METHODS.add("delete");
        HTTP_METHODS.add("options");
        HTTP_METHODS.add("head");
        HTTP_METHODS.add("trace");
    }

    private final ObjectMapper mapper = new ObjectMapper();

    /**
     * Parses the given OpenAPI JSON string and returns a compact array of API summaries.
     *
     * @param openApiJson the raw OpenAPI v3 JSON content
     * @return a JSON array string, e.g. {@code [{"path":"/users","method":"GET","parameters":{…}}]}
     * @throws IOException if the JSON cannot be parsed
     */
    public String extract(String openApiJson) throws IOException {
        JsonNode spec = mapper.readTree(openApiJson);
        ArrayNode apis = extractApis(spec);
        return mapper.writeValueAsString(apis);
    }

    /**
     * Parses the given OpenAPI JSON string and returns the compact API summaries as a {@link
     * JsonNode}.
     *
     * @param openApiJson the raw OpenAPI v3 JSON content
     * @return a JSON array node
     * @throws IOException if the JSON cannot be parsed
     */
    public JsonNode extractAsNode(String openApiJson) throws IOException {
        JsonNode spec = mapper.readTree(openApiJson);
        return extractApis(spec);
    }

    /**
     * Iterates all paths/methods in the spec and returns an array of extracted API entries.
     *
     * @param spec parsed OpenAPI root node
     * @return array of {@code {"path","method","parameters"}} objects
     */
    public ArrayNode extractApis(JsonNode spec) {
        JsonNode components = spec.path("components");
        JsonNode paths = spec.path("paths");
        ArrayNode apis = mapper.createArrayNode();

        if (!paths.isObject()) {
            return apis;
        }

        Iterator<String> pathNames = paths.fieldNames();
        while (pathNames.hasNext()) {
            String path = pathNames.next();
            JsonNode pathItem = paths.get(path);

            // Common parameters shared across all methods in this path
            JsonNode commonParameters = pathItem.path("parameters");

            Iterator<String> fieldNames = pathItem.fieldNames();
            while (fieldNames.hasNext()) {
                String method = fieldNames.next().toLowerCase();
                if (!HTTP_METHODS.contains(method)) {
                    continue;
                }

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
                apis.add(apiEntry);
            }
        }

        LOGGER.info("Extracted {} API endpoints from OpenAPI spec", apis.size());
        return apis;
    }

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
        if (node == null || node.isNull() || node.isMissingNode()) {
            return node;
        }
        if (!node.has("$ref")) {
            return node;
        }
        if (components == null || components.isNull() || components.isMissingNode()) {
            return node;
        }

        String ref = node.get("$ref").asText();
        String[] parts = ref.replaceFirst("^#/", "").split("/");
        JsonNode current = components;
        for (int i = 1; i < parts.length; i++) {
            current = current.path(parts[i]);
            if (current == null || current.isNull() || current.isMissingNode()) {
                LOGGER.debug("Could not resolve $ref: {}", ref);
                return node;
            }
        }
        return current;
    }
}
