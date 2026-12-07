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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;

class BolaOwnershipTest {

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test id.
    private static String id(String token) {
        return BolaOwnership.identityOf(
                Map.of("Authorization", "Bearer " + token, "Content-Type", "application/json"));
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test identityIgnoresNonCredentialHeaders.
    @Test
    void identityIgnoresNonCredentialHeaders() {
        assertThat(BolaOwnership.identityOf(Map.of("Content-Type", "application/json"))).isEmpty();
        assertThat(BolaOwnership.identityOf(null)).isEmpty();
        assertThat(id("a")).isNotEqualTo(id("b")).contains("authorization");
    }

    // Chức năng: Đọc và phân tích dữ liệu đầu vào.
    @Test
    void readerWithAnotherCredentialThanTheCreatorIsAFinding() {
        BolaOwnership ownership = new BolaOwnership();
        ownership.recordWrite(id("alice"));

        assertThat(ownership.denial(id("bob"))).isNull();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test ownerReadingOwnObjectIsNotAFinding.
    @Test
    void ownerReadingOwnObjectIsNotAFinding() {
        BolaOwnership ownership = new BolaOwnership();
        ownership.recordWrite(id("alice"));

        assertThat(ownership.denial(id("alice"))).contains("same credential");
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test aCheckWithoutAnyEarlierWriteIsNotAFinding.
    @Test
    void aCheckWithoutAnyEarlierWriteIsNotAFinding() {
        assertThat(new BolaOwnership().denial(id("bob"))).contains("no earlier request");
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // anApplicationWithoutCredentialsIsJudgedOnTheCreationAlone.
    @Test
    void anApplicationWithoutCredentialsIsJudgedOnTheCreationAlone() {
        BolaOwnership ownership = new BolaOwnership();
        ownership.recordWrite("");

        assertThat(ownership.denial("")).isNull();
        assertThat(ownership.denial(id("bob"))).isNull();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test responsesThatCanNeverProveAccessAreDenied.
    @Test
    void responsesThatCanNeverProveAccessAreDenied() {
        assertThat(BolaOwnership.responseDenial("POST", 200, "{\"token\":\"x\"}", true))
                .contains("login or registration");
        assertThat(BolaOwnership.responseDenial("GET", 403, "", false)).contains("403");
        assertThat(BolaOwnership.responseDenial("PUT", 204, "", false)).contains("empty body");
        assertThat(BolaOwnership.responseDenial("GET", 200, "{\"secret\":\"s\"}", false)).isNull();
        assertThat(BolaOwnership.responseDenial("PUT", 200, "{\"email\":\"e\"}", false)).isNull();
    }
}
