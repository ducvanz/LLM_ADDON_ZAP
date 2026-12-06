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
<<<<<<< HEAD
import java.util.HashSet;
=======
<<<<<<< HEAD
import java.util.HashSet;
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Deterministic, dataset-independent evidence for Mass Assignment: a property that ordinary
 * requests never send was injected into a successful write and then read back with the same value.
 * It does not depend on how the LLM worded its {@code matching} (which in practice often checks a
 * different property than the one that was actually accepted).
 *
 * <p>Guards against false positives: the write must return 2xx (a leftover record cannot make a
 * failed write look successful), the property must be absent from every ordinary write seen during
 * reconnaissance, a value that already appears in the request URL is ignored (a PUT echoing the id
 * it was addressed by proves nothing) and trivial default values (null, false, 0, empty) are
 * ignored.
 */
public final class EchoCheck {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private EchoCheck() {}

    /** One executed request with the response it received. */
    public record Step(String method, String url, String body, int status, String responseBody) {}

    /** The injected property and where it was written and read back. */
    public record Finding(
            int writeIndex, int readIndex, String property, String value, Step write, Step read) {}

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
<<<<<<< HEAD
                Set<String> identity = identityValues(body, name);
=======
<<<<<<< HEAD
                Set<String> identity = identityValues(body, name);
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                for (int j = i + 1; j < steps.size(); j++) {
                    Step read = steps.get(j);
                    if (!"GET".equals(read.method()) || read.status() != 200) {
                        continue;
                    }
                    JsonNode response = parse(read.responseBody());
<<<<<<< HEAD
                    if (response != null
                            && containsProperty(response, name, text, identity, false, 0)) {
=======
<<<<<<< HEAD
                    if (response != null
                            && containsProperty(response, name, text, identity, false, 0)) {
=======
                    if (response != null && containsProperty(response, name, text, 0)) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                        return Optional.of(new Finding(i, j, name, text, write, read));
                    }
                }
            }
        }
        return Optional.empty();
    }

    private static boolean isWrite(String method) {
        return "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
    }

    private static boolean ok(int status) {
        return status >= 200 && status < 300;
    }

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

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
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
<<<<<<< HEAD
=======
=======
    private static boolean containsProperty(JsonNode node, String name, String text, int depth) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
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
<<<<<<< HEAD
                        && sameValue(child.asText(), text)
=======
<<<<<<< HEAD
                        && child.asText().equals(text)
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                        && (!inArray || identity.isEmpty() || sharesIdentity(node, identity))) {
                    return true;
                }
                if (containsProperty(child, name, text, identity, inArray, depth + 1)) {
<<<<<<< HEAD
=======
=======
                        && child.asText().equals(text)) {
                    return true;
                }
                if (containsProperty(child, name, text, depth + 1)) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                    return true;
                }
            }
        } else if (node.isArray()) {
            for (JsonNode item : node) {
<<<<<<< HEAD
                if (containsProperty(item, name, text, identity, true, depth + 1)) {
=======
<<<<<<< HEAD
                if (containsProperty(item, name, text, identity, true, depth + 1)) {
=======
                if (containsProperty(item, name, text, depth + 1)) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                    return true;
                }
            }
        }
        return false;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    private static boolean sharesIdentity(JsonNode record, Set<String> identity) {
        for (JsonNode value : record) {
            if (value.isValueNode() && identity.contains(value.asText())) {
                return true;
            }
        }
        return false;
    }

<<<<<<< HEAD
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

=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
    private static JsonNode parse(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return MAPPER.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }
}
