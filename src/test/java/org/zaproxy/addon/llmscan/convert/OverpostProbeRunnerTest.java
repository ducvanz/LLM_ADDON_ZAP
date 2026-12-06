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

import java.util.List;
import org.junit.jupiter.api.Test;

class OverpostProbeRunnerTest {

    // Chức năng: Kiểm tra điều kiện shouldDetectRejectedWriteBodies.
    @Test
    void shouldDetectRejectedWriteBodies() {
        assertThat(
                        OverpostProbeRunner.writeRejected(
                                List.of(
                                        "request=POST http://h/users\nrequestBody={}\nresponseStatus=400\nresponseBody=x")))
                .isTrue();
        assertThat(
                        OverpostProbeRunner.writeRejected(
                                List.of(
                                        "request=PUT http://h/u/1\nresponseStatus=422\nresponseBody=")))
                .isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotRetryOnSuccessReadsOrAuthErrors.
    @Test
    void shouldNotRetryOnSuccessReadsOrAuthErrors() {
        assertThat(
                        OverpostProbeRunner.writeRejected(
                                List.of(
                                        "request=POST http://h/users\nresponseStatus=201\nresponseBody=",
                                        "request=GET http://h/users\nresponseStatus=400\nresponseBody=",
                                        "request=POST http://h/x\nresponseStatus=401\nresponseBody=")))
                .isFalse();
    }
}
