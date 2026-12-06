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

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.convert.PrivilegeCorroboration.Verdict;

class AccountShapeTest {

    private static final String ACCEPTED =
            "{\"name\":\"LlmScanName{{run_id}}\",\"email\":\"e{{run_id}}@x.com\","
                    + "\"password\":\"P{{run_id}}\"}";

    // Chức năng: Kiểm tra điều kiện shouldAddTheFieldsAnAcceptedSignupHadButTheScenarioForgot.
    @Test
    void shouldAddTheFieldsAnAcceptedSignupHadButTheScenarioForgot() {
        List<String> added = new ArrayList<>();

        String body =
                AccountShape.complete(
                        "{\"email\": \"writer_{{run_id}}@example.com\", \"password\": \"S!{{run_id}}\","
                                + " \"role\": \"admin\"}",
                        ACCEPTED,
                        added);

        assertThat(added).containsExactly("name");
        assertThat(body)
                .contains("\"name\":\"LlmScanName{{run_id}}\"")
                .contains("writer_{{run_id}}@example.com")
                .contains("\"role\":\"admin\"");
    }

    // Chức năng: Kiểm tra điều kiện shouldLeaveACompleteOrUnknownBodyAlone.
    @Test
    void shouldLeaveACompleteOrUnknownBodyAlone() {
        List<String> added = new ArrayList<>();

        assertThat(AccountShape.complete(ACCEPTED, ACCEPTED, added)).isEqualTo(ACCEPTED);
        assertThat(AccountShape.complete("not json", ACCEPTED, added)).isEqualTo("not json");
        assertThat(AccountShape.complete(ACCEPTED, null, added)).isEqualTo(ACCEPTED);
        assertThat(added).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldListTopLevelFieldNames.
    @Test
    void shouldListTopLevelFieldNames() {
        assertThat(AccountShape.fieldNames("{\"a\":1,\"b\":{\"c\":2}}")).containsExactly("a", "b");
        assertThat(AccountShape.fieldNames("[1]")).isEmpty();
        assertThat(AccountShape.fieldNames(null)).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldRecogniseAPrivilegeClaim.
    @Test
    void shouldRecogniseAPrivilegeClaim() {
        assertThat(PrivilegeCorroboration.isPrivilegeClaim("Check user has role=admin", Set.of()))
                .isTrue();
        assertThat(PrivilegeCorroboration.isPrivilegeClaim("Check id equals 5", Set.of("is_admin")))
                .isTrue();
        assertThat(PrivilegeCorroboration.isPrivilegeClaim("Check id equals 5", Set.of("name")))
                .isFalse();
        assertThat(PrivilegeCorroboration.isPrivilegeClaim("The badge colour is red", Set.of()))
                .isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldJudgeFromTheRepeatedDeniedReads.
    @Test
    void shouldJudgeFromTheRepeatedDeniedReads() {
        assertThat(PrivilegeCorroboration.verdict(List.of(401, 403)))
                .isEqualTo(Verdict.STILL_DENIED);
        assertThat(PrivilegeCorroboration.verdict(List.of(401, 200))).isEqualTo(Verdict.EFFECTIVE);
        assertThat(PrivilegeCorroboration.verdict(List.of(404))).isEqualTo(Verdict.UNKNOWN);
        assertThat(PrivilegeCorroboration.verdict(List.of())).isEqualTo(Verdict.UNKNOWN);
    }
}
