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
package org.zaproxy.addon.llmscan.confirm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

public final class EchoCheck {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private EchoCheck() {}

    // Chức năng: Xử lý bước Step trong lớp EchoCheck.
    /** One executed request with the response it received. */
    public record Step(String method, String url, String body, int status, String responseBody) {}

    // Chức năng: Xử lý bước Finding trong lớp EchoCheck.
    /** The injected property and where it was written and read back. */
    public record Finding(
            int writeIndex, int readIndex, String property, String value, Step write, Step read) {}

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    /**
     * @param steps the executed steps of one scenario, in order
     * @param knownGood lower-case names of properties that ordinary (non-attack) writes sent
     * @return the first injected property that was echoed back, if any
     */
    public static Optional<Finding> find(List<Step> steps, Set<String> knownGood) {
        for (int i = 0; i < steps.size(); i++) {
            Step write = steps.get(i);
            if (!isWrite(write.method()) || !ok(write.status())) {
                continue;
            }
            JsonNode body = parse(write.body());
            if (body == null || !body.isObject()) {
                continue;
            }
            Iterator<String> names = body.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                JsonNode value = body.get(name);
                if (knownGood.contains(name.toLowerCase(Locale.ROOT)) || !isMeaningful(value)) {
                    continue;
                }
                String text = value.asText();
                if (write.url() != null && write.url().contains(text)) {
                    continue;
                }
                Set<String> identity = identityValues(body, name);
                // Many APIs return the created/updated resource directly in the write's own 2xx
                // response - the simplest, most reliable evidence there is, and the only one a
                // later read that happens to be scoped to "my own records" (e.g. filtered by a
                // user_id the write itself just overwrote) can never defeat by being inaccessible
                // or no longer matching. Checked before any later GET.
                JsonNode ownResponse = parse(write.responseBody());
                if (ownResponse != null
                        && containsProperty(ownResponse, name, text, identity, false, 0)) {
                    return Optional.of(new Finding(i, i, name, text, write, write));
                }
                for (int j = i + 1; j < steps.size(); j++) {
                    Step read = steps.get(j);
                    if (!"GET".equals(read.method()) || read.status() != 200) {
                        continue;
                    }
                    JsonNode response = parse(read.responseBody());
                    if (response != null
                            && containsProperty(response, name, text, identity, false, 0)) {
                        return Optional.of(new Finding(i, j, name, text, write, read));
                    }
                }
            }
        }
        return Optional.empty();
    }

    // Chức năng: Kiểm tra response có lặp lại giá trị property được gửi hay không.
    /**
     * Whether {@code responseBody} contains {@code name} (case-insensitive, up to 3 levels deep)
     * holding exactly {@code value} - the same structural check {@link #find} uses to confirm a
     * finding, exposed so corroboration (e.g. a decoy property) can reuse it without caring what
     * real field names look like.
     */
    public static boolean echoesProperty(String responseBody, String name, String value) {
        JsonNode response = parse(responseBody);
        return response != null && containsProperty(response, name, value, Set.of(), false, 0);
    }

    // Chức năng: Xử lý bước OverwriteFinding trong lớp EchoCheck.
    /** A second write that reused an earlier write's id and overwrote its content. */
    public record OverwriteFinding(
            int firstWriteIndex,
            int secondWriteIndex,
            int readIndex,
            String property,
            String value,
            Step firstWrite,
            Step secondWrite,
            Step read) {}

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    /**
     * Two independent writes that both claim the same client-chosen {@code id}, where a later read
     * shows the SECOND write's data: nothing enforced that the id was unique or owned by whoever
     * sent the first write, so the second one silently overwrote it. Unlike {@link #find}, this
     * never excludes "known good" properties - the issue here is not that an unexpected field
     * exists, it is that a plain create silently overwrote someone else's record, which is just as
     * true of an ordinary, fully-documented field.
     *
     * @param steps the executed steps of one scenario, in order
     * @return the first such overwrite, if any
     */
    public static Optional<OverwriteFinding> findOverwrite(List<Step> steps) {
        for (int i = 0; i < steps.size(); i++) {
            Step first = steps.get(i);
            if (!isWrite(first.method()) || !ok(first.status())) {
                continue;
            }
            JsonNode firstBody = parse(first.body());
            if (firstBody == null || !firstBody.isObject()) {
                continue;
            }
            String firstId = textField(firstBody, "id");
            if (firstId == null) {
                continue;
            }
            for (int j = i + 1; j < steps.size(); j++) {
                Step second = steps.get(j);
                if (!isWrite(second.method()) || !ok(second.status())) {
                    continue;
                }
                JsonNode secondBody = parse(second.body());
                if (secondBody == null || !secondBody.isObject()) {
                    continue;
                }
                String secondId = textField(secondBody, "id");
                if (secondId == null || !secondId.equals(firstId)) {
                    continue;
                }
                Map.Entry<String, String> diff = firstDifferingProperty(firstBody, secondBody);
                if (diff == null) {
                    continue;
                }
                for (int k = j + 1; k < steps.size(); k++) {
                    Step read = steps.get(k);
                    if (!"GET".equals(read.method()) || read.status() != 200) {
                        continue;
                    }
                    JsonNode response = parse(read.responseBody());
                    if (response != null
                            && containsProperty(
                                    response, diff.getKey(), diff.getValue(), Set.of(), false, 0)) {
                        return Optional.of(
                                new OverwriteFinding(
                                        i,
                                        j,
                                        k,
                                        diff.getKey(),
                                        diff.getValue(),
                                        first,
                                        second,
                                        read));
                    }
                }
            }
        }
        return Optional.empty();
    }

    // Chức năng: Đọc giá trị text của field trong JSON object.
    private static String textField(JsonNode object, String name) {
        for (var entry : object.properties()) {
            if (entry.getKey().equalsIgnoreCase(name) && entry.getValue().isTextual()) {
                return entry.getValue().asText();
            }
        }
        return null;
    }

    /** The first property of {@code secondBody} whose value differs from {@code firstBody}'s. */
    private static Map.Entry<String, String> firstDifferingProperty(
            JsonNode firstBody, JsonNode secondBody) {
        for (var entry : secondBody.properties()) {
            String name = entry.getKey();
            if (name.equalsIgnoreCase("id") || !isMeaningful(entry.getValue())) {
                continue;
            }
            JsonNode before = firstBody.get(name);
            String afterText = entry.getValue().asText();
            if (before == null || !before.isValueNode() || !sameValue(before.asText(), afterText)) {
                return Map.entry(name, afterText);
            }
        }
        return null;
    }

    // Chức năng: Kiểm tra trạng thái Write.
    private static boolean isWrite(String method) {
        return "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
    }

    // Chức năng: Kiểm tra status code có thuộc nhóm thành công hay không.
    private static boolean ok(int status) {
        return status >= 200 && status < 300;
    }

    // Chức năng: Kiểm tra trạng thái Meaningful.
    private static boolean isMeaningful(JsonNode value) {
        if (value == null || !value.isValueNode() || value.isNull()) {
            return false;
        }
        if (value.isBoolean()) {
            return value.asBoolean();
        }
        if (value.isNumber()) {
            return value.asDouble() != 0;
        }
        return !value.asText().isBlank();
    }

    // Chức năng: Thu thập các giá trị định danh dùng để so sánh actor.
    /** Other string values the write sent: they identify the record that was just written. */
    private static Set<String> identityValues(JsonNode body, String injected) {
        Set<String> values = new HashSet<>();
        for (var entry : body.properties()) {
            JsonNode value = entry.getValue();
            if (!entry.getKey().equals(injected)
                    && value.isTextual()
                    && value.asText().length() >= 3) {
                values.add(value.asText());
            }
        }
        return values;
    }

    // Chức năng: Kiểm tra điều kiện containsProperty.
    /**
     * A match inside a list must belong to the record that was written (it shares another value the
     * write sent): otherwise another record that already holds the value, such as the seeded admin
     * in a user listing, would look like a read-back.
     */
    private static boolean containsProperty(
            JsonNode node,
            String name,
            String text,
            Set<String> identity,
            boolean inArray,
            int depth) {
        if (node == null || depth > 3) {
            return false;
        }
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String field = names.next();
                JsonNode child = node.get(field);
                if (field.equalsIgnoreCase(name)
                        && child.isValueNode()
                        && sameValue(child.asText(), text)
                        && (!inArray || identity.isEmpty() || sharesIdentity(node, identity))) {
                    return true;
                }
                if (containsProperty(child, name, text, identity, inArray, depth + 1)) {
                    return true;
                }
            }
        } else if (node.isArray()) {
            for (JsonNode item : node) {
                if (containsProperty(item, name, text, identity, true, depth + 1)) {
                    return true;
                }
            }
        }
        return false;
    }

    // Chức năng: So sánh các giá trị để xác định quan hệ giữa chúng.
    private static boolean sharesIdentity(JsonNode record, Set<String> identity) {
        for (JsonNode value : record) {
            if (value.isValueNode() && identity.contains(value.asText())) {
                return true;
            }
        }
        return false;
    }

    // Chức năng: So sánh các giá trị để xác định quan hệ giữa chúng.
    /** Equal as text, or numerically (a server may echo the integer 5 back as 5.0). */
    private static boolean sameValue(String read, String sent) {
        if (read.equals(sent)) {
            return true;
        }
        try {
            return new java.math.BigDecimal(read).compareTo(new java.math.BigDecimal(sent)) == 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    private static JsonNode parse(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return MAPPER.readTree(json);
        } catch (Exception | LinkageError e) {
            return null;
        }
    }
}
