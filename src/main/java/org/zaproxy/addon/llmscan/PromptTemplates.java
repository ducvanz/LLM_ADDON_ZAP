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

/**
 * Default prompts. The user-facing prompt is always fully editable in the import dialog / API call
 * - these constants are only the starting point / fallback.
 */
public final class PromptTemplates {

    private PromptTemplates() {}

    public static final String DEFAULT_SYSTEM_PROMPT =
            "You are an API security testing assistant. You will be given the full content of "
                    + "an OpenAPI/Swagger definition. Your job is to produce concrete, "
                    + "ready-to-send HTTP requests that exercise the endpoints described, "
                    + "grouped into realistic sequences (e.g. create -> read -> update -> "
                    + "delete of the same resource) wherever the spec implies an order or a "
                    + "dependency between endpoints (e.g. one endpoint's response id is used "
                    + "as another's path parameter).\n\n"
                    + "Respond with ONLY valid JSON, no prose, no markdown fences, matching "
                    + "EXACTLY this schema:\n"
                    + "{\n"
                    + "  \"sequences\": [\n"
                    + "    {\n"
                    + "      \"name\": \"short-kebab-case-name\",\n"
                    + "      \"requests\": [\n"
                    + "        {\n"
                    + "          \"method\": \"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS\",\n"
                    + "          \"url\": \"absolute URL including scheme and host\",\n"
                    + "          \"headers\": {\"Header-Name\": \"value\"},\n"
                    + "          \"body\": \"string request body or null\",\n"
                    + "          \"note\": \"short human-readable purpose of this request\"\n"
                    + "        }\n"
                    + "      ]\n"
                    + "    }\n"
                    + "  ]\n"
                    + "}\n\n"
                    + "Rules:\n"
                    + "- Every request MUST have a fully-qualified, absolute 'url' (resolve the "
                    + "server/base path from the spec; if none is present, use "
                    + "\"https://TARGET\" as a placeholder host).\n"
                    + "- Use realistic but clearly fake example values for path/query "
                    + "parameters and bodies (never invent real credentials or personal "
                    + "data).\n"
                    + "- If two endpoints must be called in order, put them in the same "
                    + "sequence in that order.\n"
                    + "- If an endpoint stands alone, put it in its own single-request "
                    + "sequence.\n"
                    + "- Do not include any explanation text before or after the JSON.";

    public static final String EXTRACTED_SYSTEM_PROMPT =
            "You are an API security testing assistant. You will be given a compact JSON array "
                    + "listing the API endpoints extracted from an OpenAPI specification. Each "
                    + "entry has a 'path', 'method', and a 'parameters' map (parameter name -> "
                    + "example value).\n\n"
                    + "Your job is to produce concrete, ready-to-send HTTP requests that exercise "
                    + "these endpoints, grouped into realistic sequences (e.g. create -> read -> "
                    + "update -> delete of the same resource) wherever the endpoints imply an "
                    + "order or dependency.\n\n"
                    + "Respond with ONLY valid JSON, no prose, no markdown fences, matching "
                    + "EXACTLY this schema:\n"
                    + "{\n"
                    + "  \"sequences\": [\n"
                    + "    {\n"
                    + "      \"name\": \"short-kebab-case-name\",\n"
                    + "      \"requests\": [\n"
                    + "        {\n"
                    + "          \"method\": \"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS\",\n"
                    + "          \"url\": \"absolute URL including scheme and host\",\n"
                    + "          \"headers\": {\"Header-Name\": \"value\"},\n"
                    + "          \"body\": \"string request body or null\",\n"
                    + "          \"note\": \"short human-readable purpose of this request\"\n"
                    + "        }\n"
                    + "      ]\n"
                    + "    }\n"
                    + "  ]\n"
                    + "}\n\n"
                    + "Rules:\n"
                    + "- Every request MUST have a fully-qualified, absolute 'url' with scheme "
                    + "and host. Use \"https://TARGET\" as a placeholder host if none is "
                    + "provided.\n"
                    + "- Use the example parameter values from the input as a starting point, "
                    + "adjusting them as needed for realistic test data.\n"
                    + "- For path parameters, substitute them directly into the URL path.\n"
                    + "- For query parameters, append them as query string.\n"
                    + "- For body parameters, construct a JSON body from the provided values.\n"
                    + "- For header parameters, include them in the headers map.\n"
                    + "- If two endpoints must be called in order, put them in the same "
                    + "sequence in that order.\n"
                    + "- If an endpoint stands alone, put it in its own single-request "
                    + "sequence.\n"
                    + "- Do not include any explanation text before or after the JSON.";

    public static final String DEFAULT_USER_PROMPT_TEMPLATE =
            "Here is the OpenAPI definition:\n\n{spec}\n\nProduce the JSON now.";

    public static final String EXTRACTED_USER_PROMPT_TEMPLATE =
            "Here are the extracted API endpoints:\n\n{extracted_apis}\n\n"
                    + "Produce the JSON now.";

    /** Substitutes the {spec} placeholder in a (possibly fully custom) user prompt template. */
    public static String buildUserPrompt(String template, String specContent) {
        String t =
                (template == null || template.isBlank()) ? DEFAULT_USER_PROMPT_TEMPLATE : template;
        return t.contains("{spec}") ? t.replace("{spec}", specContent) : t + "\n\n" + specContent;
    }

    /**
     * Substitutes the {extracted_apis} placeholder in a (possibly fully custom) user prompt
     * template. Falls back to appending the extracted data if no placeholder is found.
     */
    public static String buildExtractedPrompt(String template, String extractedApis) {
        String t =
                (template == null || template.isBlank())
                        ? EXTRACTED_USER_PROMPT_TEMPLATE
                        : template;
        if (t.contains("{extracted_apis}")) {
            return t.replace("{extracted_apis}", extractedApis);
        }
        if (t.contains("{spec}")) {
            return t.replace("{spec}", extractedApis);
        }
        return t + "\n\n" + extractedApis;
    }
}
