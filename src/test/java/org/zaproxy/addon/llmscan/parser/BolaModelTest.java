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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.BolaModel.Kind;

/** Ownership classification of the BOLA flow. */
class BolaModelTest {

    // Chức năng: Trích xuất thông tin cần thiết từ dữ liệu nguồn.
    private static String extract(String file) throws Exception {
        Path path = Path.of("simulator", file);
        assumeTrue(Files.exists(path));
        return new OpenApiExtractor().extract(Files.readString(path));
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test libraryApiHasNoLoginAndBooksHaveNoOwner.
    @Test
    void libraryApiHasNoLoginAndBooksHaveNoOwner() throws Exception {
        BolaModel model = BolaModel.from(extract("owasp.json"));

        assertFalse(model.hasIdentity());
        // The user object is the account: no identity means missing authentication on it.
        assertEquals(Kind.NO_IDENTITY, model.classify("GET", "http://h/users/7").kind());
        assertEquals(Kind.NO_IDENTITY, model.classify("DELETE", "http://h/users/7").kind());
        // "users" on a book is the list of renters, not an owner: public catalogue / BFLA.
        assertEquals(Kind.UNOWNED_READ, model.classify("GET", "http://h/books/3").kind());
        assertEquals(Kind.FUNCTION_LEVEL, model.classify("DELETE", "http://h/books/3").kind());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test vampiBookReadStaysObjectLevel.
    @Test
    void vampiBookReadStaysObjectLevel() throws Exception {
        BolaModel model = BolaModel.from(extract("openapi_vampi.json"));

        assertTrue(model.hasIdentity());
        // No response schema for the book: ownership is unknown, never "public".
        assertEquals(
                Kind.OBJECT_LEVEL, model.classify("GET", "http://h/books/v1/some-title").kind());
        assertEquals(Kind.OBJECT_LEVEL, model.classify("GET", "http://h/users/v1/alice").kind());
    }

    // Chức năng: Chuẩn bị hoặc xử lý dữ liệu cho bước sau.
    @Test
    void collectionListingIsNotObjectAccess() throws Exception {
        BolaModel model = BolaModel.from(extract("owasp.json"));

        assertEquals(Kind.UNOWNED_READ, model.classify("GET", "http://h/users").kind());
        assertEquals(Kind.UNOWNED_READ, model.classify("GET", "http://h/books?page=1").kind());
        // A sub-resource of an object (not in the spec) is still object access.
        assertEquals(Kind.NO_IDENTITY, model.classify("GET", "http://h/users/7/books").kind());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // urlOutsideTheSpecKeepsTheObjectLevelDefault.
    @Test
    void urlOutsideTheSpecKeepsTheObjectLevelDefault() throws Exception {
        BolaModel model = BolaModel.from(extract("openapi_vampi.json"));

        assertEquals(Kind.OBJECT_LEVEL, model.classify("GET", "http://h/other/9").kind());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test ownershipFactsTellTheModelWhatNotToAssume.
    @Test
    void ownershipFactsTellTheModelWhatNotToAssume() throws Exception {
        String facts = BolaModel.from(extract("owasp.json")).describeOwnership();

        assertTrue(facts.contains("/books/{id}: no field links it to a user"), facts);
        assertTrue(facts.contains("/users/{id}: the object IS a user account"), facts);
        assertTrue(facts.contains("NO login"), facts);
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // coverageListsOnlyObjectOperationsNotYetVerified.
    @Test
    void coverageListsOnlyObjectOperationsNotYetVerified() throws Exception {
        BolaModel model = BolaModel.from(extract("openapi_vampi.json"));

        String op = model.operationOf("GET", "http://h/books/v1/my_title");
        assertEquals("GET /books/v1/{book_title}", op);
        assertEquals(
                "PUT /users/v1/{username}/password",
                model.operationOf("PUT", "http://h/users/v1/bob/password"));
        java.util.List<String> before = model.untestedObjectOperations(java.util.Set.of());
        assertTrue(before.contains("GET /books/v1/{book_title}"), before.toString());
        assertFalse(model.untestedObjectOperations(java.util.Set.of(op)).contains(op));
        // Login/registration are not object operations.
        assertTrue(before.stream().noneMatch(o -> o.contains("login")), before.toString());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // coverageSkipsPublicCatalogueAndFunctionLevelOperations.
    @Test
    void coverageSkipsPublicCatalogueAndFunctionLevelOperations() throws Exception {
        java.util.List<String> ops =
                BolaModel.from(extract("owasp.json")).untestedObjectOperations(java.util.Set.of());

        assertTrue(ops.contains("GET /users/{id}"), ops.toString());
        assertFalse(ops.contains("GET /books/{id}"), ops.toString());
        assertFalse(ops.contains("DELETE /books/{id}"), ops.toString());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test bolaMemoLinesSurviveTheMemoFilter.
    @Test
    void bolaMemoLinesSurviveTheMemoFilter() {
        String facts =
                "round=1, tag=t, scenarios=2"
                        + org.zaproxy.addon.llmscan.PromptTemplates.bolaMemoFacts(
                                java.util.List.of("PUT /users/v1/{username}/password"),
                                java.util.List.of());

        String memo = org.zaproxy.addon.llmscan.PromptTemplates.updateMemo("", facts);

        assertTrue(
                memo.contains(
                        "bolaCoverage=untestedObjectEndpoints: PUT /users/v1/{username}/password"),
                memo);
        assertTrue(memo.contains("bolaNotProven=none"), memo);
    }
}
