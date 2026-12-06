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
package org.zaproxy.addon.llmscan.convert;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.List;

/**
 * Keeps a scenario's own registration request in the shape the server is known to accept.
 *
 * <p>An LLM-written signup often leaves out a field the API requires (for example a display name),
 * which the server answers with HTTP 422 and the whole scenario then fails. When an earlier
 * registration was accepted, fields of that accepted request that the scenario's body lacks are
 * added with the accepted request's values (which are templates over {@code {{run_id}}}). Fields
 * the scenario adds on top, such as the property it injects, are never touched.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class AccountShape {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private AccountShape() {}

    // Chức năng: Lấy tên các field ở cấp ngoài cùng của JSON body.
    /** Names of the top-level fields of a JSON object body; empty for anything else. */
    public static List<String> fieldNames(String body) {
        List<String> names = new ArrayList<>();
        if (body == null || body.isBlank()) {
            return names;
        }
        try {
            JsonNode node = MAPPER.readTree(body);
            if (node.isObject()) {
                node.properties().forEach(f -> names.add(f.getKey()));
            }
        } catch (JsonProcessingException | LinkageError e) {
            // not JSON: no fields
        }
        return names;
    }

    // Chức năng: Bổ sung các field còn thiếu theo body đăng ký mà server đã chấp nhận.
    /**
     * @param body the scenario's request body (JSON object text)
     * @param acceptedTemplate the body of a registration the server accepted, or {@code null}
     * @param added receives the names of the fields that were added
     * @return the completed body, or {@code body} itself when nothing needed adding or either side
     *     is not a JSON object
     */
    public static String complete(String body, String acceptedTemplate, List<String> added) {
        if (body == null || acceptedTemplate == null) {
            return body;
        }
        try {
            JsonNode own = MAPPER.readTree(body);
            JsonNode accepted = MAPPER.readTree(acceptedTemplate);
            if (!(own instanceof ObjectNode ownObject) || !accepted.isObject()) {
                return body;
            }
            accepted.properties()
                    .forEach(
                            field -> {
                                if (!ownObject.has(field.getKey())) {
                                    ownObject.set(field.getKey(), field.getValue());
                                    added.add(field.getKey());
                                }
                            });
            return added.isEmpty() ? body : MAPPER.writeValueAsString(ownObject);
        } catch (JsonProcessingException | LinkageError e) {
            return body;
        }
    }
}
