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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

/** A positional pick from a list must give way to the id the scenario's own create returned. */
class BolaCreatedIdTest {

    // Chức năng: Tạo OpenAPI/spec mẫu dùng trong test.
    private static HttpRequestSpec spec(String method, Map<String, String> extract) {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod(method);
        spec.setUrl("http://h/users");
        spec.setExtract(extract);
        return spec;
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test listPositionIsReplacedByTheCreatedId.
    @Test
    void listPositionIsReplacedByTheCreatedId() {
        RequestCache cache = new RequestCache();
        String[] created = {null};

        HistoryImporter.bindCreatedId(
                spec("POST", Map.of()),
                201,
                "{\"id\":43,\"userName\":\"a\"}",
                Map.of(),
                cache,
                created);
        // The server listed a pre-existing object (id 2) at that position.
        cache.put("user_a_id", "2");
        HistoryImporter.bindCreatedId(
                spec("GET", Map.of("user_a_id", "_embedded.userList[-1].id")),
                200,
                "{}",
                Map.of(),
                cache,
                created);

        assertEquals("43", cache.get("user_a_id"));
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test locationHeaderIsUsedWhenTheBodyHasNoId.
    @Test
    void locationHeaderIsUsedWhenTheBodyHasNoId() {
        RequestCache cache = new RequestCache();
        String[] created = {null};

        HistoryImporter.bindCreatedId(
                spec("POST", Map.of()),
                201,
                "",
                Map.of("location", "http://h/users/77"),
                cache,
                created);
        HistoryImporter.bindCreatedId(
                spec("GET", Map.of("id", "[0].id")), 200, "[]", Map.of(), cache, created);

        assertEquals("77", cache.get("id"));
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // nothingIsBoundWithoutACreateOrForOtherExtracts.
    @Test
    void nothingIsBoundWithoutACreateOrForOtherExtracts() {
        RequestCache cache = new RequestCache();
        String[] created = {null};

        HistoryImporter.bindCreatedId(
                spec("GET", Map.of("x", "[-1].id")), 200, "[]", Map.of(), cache, created);
        assertNull(cache.get("x"));

        HistoryImporter.bindCreatedId(
                spec("POST", Map.of()), 201, "{\"id\":5}", Map.of(), cache, created);
        HistoryImporter.bindCreatedId(
                spec("GET", Map.of("name", "userName")), 200, "{}", Map.of(), cache, created);
        assertNull(cache.get("name"));
    }
}
