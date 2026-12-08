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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Applies progressive, security-aware compaction to extracted OpenAPI data. */
public final class ContextBudgetReducer {

    public static final int DEFAULT_BUDGET_TOKENS = 8000;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String[] SECURITY_TERMS = {
        "admin",
        "role",
        "permission",
        "privilege",
        "owner",
        "user",
        "tenant",
        "org",
        "account",
        "balance",
        "amount",
        "price",
        "cost",
        "limit",
        "credit",
        "payment",
        "state",
        "status",
        "workflow",
        "verify",
        "verified",
        "token",
        "secret",
        "key",
        "password",
        "active",
        "enabled",
        "deleted",
        "approved",
        "audit",
        "createdby",
        "updatedby",
        "version",
        "id"
    };

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private ContextBudgetReducer() {}

    // Chức năng: Chuẩn bị hoặc xử lý dữ liệu cho bước sau.
    public static Result reduce(ArrayNode source, int budgetTokens) throws IOException {
        int budget = Math.max(1, budgetTokens);
        ArrayNode result = source.deepCopy();
        int original = estimateTokens(MAPPER.writeValueAsString(result));
        if (original <= budget) {
            return new Result(
                    MAPPER.writeValueAsString(result),
                    original,
                    original,
                    0,
                    "Giữ nguyên: đầu vào nằm trong ngân sách.");
        }

        // Tier 1: these descriptive/duplicated details do not help identify writable fields.
        for (JsonNode endpoint : result) {
            if (endpoint instanceof ObjectNode) {
                ObjectNode api = (ObjectNode) endpoint;
                api.remove("auth");
                JsonNode params = api.path("params");
                if (params.isArray()) {
                    for (JsonNode param : params) {
                        if (param instanceof ObjectNode) ((ObjectNode) param).remove("description");
                    }
                }
                stripMetadata(api);
            }
        }
        int current = estimateTokens(MAPPER.writeValueAsString(result));
        if (current <= budget) {
            return result(
                    result,
                    original,
                    current,
                    1,
                    "Mức 1: bỏ auth, description và metadata phụ (src/mediaType).");
        }

        // Tier 2: keep all endpoints and field names, prioritizing likely security-sensitive
        // fields.
        for (JsonNode endpoint : result) trimFields(endpoint, 16);
        current = estimateTokens(MAPPER.writeValueAsString(result));
        if (current <= budget) {
            return result(
                    result,
                    original,
                    current,
                    2,
                    "Mức 2: giữ tối đa 16 field/schema; ưu tiên field nhạy cảm và cờ readOnly/writeOnly.");
        }

        // Tier 3 is deliberately more lossy, but still retains every endpoint and high-risk fields.
        for (JsonNode endpoint : result) trimFields(endpoint, 6);
        current = estimateTokens(MAPPER.writeValueAsString(result));
        if (current <= budget) {
            return result(
                    result,
                    original,
                    current,
                    3,
                    "Mức 3: giữ tối đa 6 field/schema; ưu tiên field nhạy cảm và cờ readOnly/writeOnly.");
        }

        List<JsonNode> ranked = new ArrayList<>();
        result.forEach(ranked::add);
        ranked.sort(Comparator.comparingInt(ContextBudgetReducer::endpointPriority).reversed());
        ArrayNode selected = MAPPER.createArrayNode();
        for (JsonNode endpoint : ranked) {
            selected.add(endpoint);
            int candidateTokens = estimateTokens(MAPPER.writeValueAsString(selected));
            if (candidateTokens > budget) {
                selected.remove(selected.size() - 1);
            }
        }
        int omitted = result.size() - selected.size();
        current = estimateTokens(MAPPER.writeValueAsString(selected));
        return result(
                selected,
                original,
                current,
                4,
                "Mức 4: giữ endpoint có khả năng ghi/có schema trước; bỏ "
                        + omitted
                        + " endpoint ít ưu tiên để vừa ngân sách.");
    }

    // Chức năng: Xử lý bước result trong lớp ContextBudgetReducer.
    private static Result result(ArrayNode data, int original, int current, int tier, String note)
            throws IOException {
        return new Result(MAPPER.writeValueAsString(data), original, current, tier, note);
    }

    // Chức năng: Xử lý bước stripMetadata trong lớp ContextBudgetReducer.
    private static void stripMetadata(ObjectNode api) {
        JsonNode request = api.path("requestBody");
        if (request instanceof ObjectNode) {
            ((ObjectNode) request).remove("src");
            ((ObjectNode) request).remove("mediaType");
        }
        JsonNode responses = api.path("responseBody");
        if (responses.isArray()) {
            for (JsonNode response : responses) {
                if (response instanceof ObjectNode) {
                    ((ObjectNode) response).remove("src");
                    ((ObjectNode) response).remove("mediaType");
                }
            }
        }
    }

    // Chức năng: Xử lý bước trimFields trong lớp ContextBudgetReducer.
    private static void trimFields(JsonNode endpoint, int maxFields) {
        if (!(endpoint instanceof ObjectNode)) return;
        ObjectNode api = (ObjectNode) endpoint;
        JsonNode params = api.path("params");
        if (params.isArray()) trimArray((ArrayNode) params, maxFields);
        trimFieldContainer(api.path("requestBody"), maxFields);
        JsonNode responses = api.path("responseBody");
        if (responses.isArray()) {
            for (JsonNode response : responses) {
                trimFieldContainer(response, maxFields);
            }
        }
    }

    // Chức năng: Xử lý bước trimFieldContainer trong lớp ContextBudgetReducer.
    private static void trimFieldContainer(JsonNode container, int maxFields) {
        if (container != null && container.isObject() && container.path("fields").isArray()) {
            trimArray((ArrayNode) container.path("fields"), maxFields);
        }
    }

    // Chức năng: Xử lý bước trimArray trong lớp ContextBudgetReducer.
    private static void trimArray(ArrayNode array, int maxFields) {
        if (array.size() <= maxFields) return;
        List<JsonNode> ordered = new ArrayList<>();
        array.forEach(ordered::add);
        ordered.sort(Comparator.comparingInt(ContextBudgetReducer::priority).reversed());
        List<JsonNode> keep = new ArrayList<>(ordered.subList(0, maxFields));
        array.removeAll();
        keep.forEach(array::add);
    }

    // Chức năng: Xác định mức ưu tiên hoặc nhãn phân loại.
    private static int priority(JsonNode field) {
        String name =
                field.path("path")
                        .asText(field.path("name").asText(""))
                        .toLowerCase(Locale.ROOT)
                        .replaceAll("[^a-z0-9]", "");
        int score = 0;
        for (String term : SECURITY_TERMS) {
            if (name.contains(term)) score += term.equals("id") ? 2 : 10;
        }
        if (field.path("readOnly").asBoolean(false)) score += 8;
        if (field.path("writeOnly").asBoolean(false)) score += 5;
        return score;
    }

    // Chức năng: Xử lý bước endpointPriority trong lớp ContextBudgetReducer.
    private static int endpointPriority(JsonNode endpoint) {
        String method = endpoint.path("method").asText("");
        int score = 0;
        if ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method)) {
            score = 30;
        } else if ("DELETE".equals(method)) {
            score = 10;
        }
        if (endpoint.has("requestBody")) score += 20;
        if (endpoint.has("responseBody")) score += 10;
        return score;
    }

    // Chức năng: Chuẩn bị hoặc xử lý dữ liệu cho bước sau.
    /** Conservative estimate, not a tokenizer-specific count. */
    public static int estimateTokens(String text) {
        return (int) Math.ceil(text.length() / 2.5);
    }

    public static final class Result {
        private final String json;
        private final int originalTokens;
        private final int estimatedTokens;
        private final int tier;
        private final String note;

        // Chức năng: Xử lý bước Result trong lớp ContextBudgetReducer.
        private Result(
                String json, int originalTokens, int estimatedTokens, int tier, String note) {
            this.json = json;
            this.originalTokens = originalTokens;
            this.estimatedTokens = estimatedTokens;
            this.tier = tier;
            this.note = note;
        }

        // Chức năng: Trả về giá trị Json.
        public String getJson() {
            return json;
        }

        // Chức năng: Trả về giá trị OriginalTokens.
        public int getOriginalTokens() {
            return originalTokens;
        }

        // Chức năng: Trả về giá trị EstimatedTokens.
        public int getEstimatedTokens() {
            return estimatedTokens;
        }

        // Chức năng: Trả về giá trị Tier.
        public int getTier() {
            return tier;
        }

        // Chức năng: Trả về giá trị Note.
        public String getNote() {
            return note;
        }
    }
}
