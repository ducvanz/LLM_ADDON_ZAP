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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.confirm.ScanKnowledge;
import org.zaproxy.addon.llmscan.parser.OpenApiExtractor;

/** Targets handed to each BOLA attack call come from the spec, untested first. */
class BolaRoundFactsTest {

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test knowledge.
    private static ScanKnowledge knowledge(String file) throws Exception {
        Path path = Path.of("simulator", file);
        assumeTrue(Files.exists(path));
        ScanKnowledge k = new ScanKnowledge();
        k.setSpec(new OpenApiExtractor().extract(Files.readString(path)));
        return k;
    }

    // Chức năng: Tạo OpenAPI/spec mẫu dùng trong test.
    private static String spec(String file) throws Exception {
        return new OpenApiExtractor().extract(Files.readString(Path.of("simulator", file)));
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test ownedObjectWithCreateComesFirst.
    @Test
    void ownedObjectWithCreateComesFirst() throws Exception {
        String focus =
                BolaRoundFacts.focus(
                        knowledge("openapi_vampi.json"),
                        new LinkedHashSet<>(),
                        spec("openapi_vampi.json"),
                        1,
                        2);

        assertTrue(focus.contains("scenario 1: GET /books/v1/{book_title}"), focus);
    }

    // Chức năng: Kiểm tra hành vi được kiểm thử bởi hàm testedTargetsMakeRoomForOthers.
    @Test
    void testedTargetsMakeRoomForOthers() throws Exception {
        Set<String> tested = new LinkedHashSet<>(Set.of("GET /books/v1/{book_title}"));

        String focus =
                BolaRoundFacts.focus(
                        knowledge("openapi_vampi.json"), tested, spec("openapi_vampi.json"), 2, 2);

        assertTrue(!focus.contains("scenario 1: GET /books/v1/{book_title}"), focus);
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // libraryTargetsTheUserObjectNotThePublicCatalogue.
    @Test
    void libraryTargetsTheUserObjectNotThePublicCatalogue() throws Exception {
        String focus =
                BolaRoundFacts.focus(
                        knowledge("owasp.json"), new LinkedHashSet<>(), spec("owasp.json"), 1, 2);

        assertTrue(focus.contains("scenario 1: GET /users/{id}"), focus);
        assertTrue(!focus.contains("/books/{id}"), focus);
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test noTargetsWithoutAModel.
    @Test
    void noTargetsWithoutAModel() {
        assertEquals("", BolaRoundFacts.focus(null, Set.of(), "[]", 1, 2));
    }
}
