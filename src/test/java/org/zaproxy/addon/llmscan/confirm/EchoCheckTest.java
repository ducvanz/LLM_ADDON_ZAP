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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.confirm.EchoCheck.Step;

class EchoCheckTest {

    private static final Set<String> KNOWN =
            Set.of("firstname", "lastname", "username", "password", "name", "version");

    private static Step write(String method, String url, String body, int status) {
        return new Step(method, url, body, status, "");
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static Step writeWithResponse(
            String method, String url, String body, int status, String responseBody) {
        return new Step(method, url, body, status, responseBody);
    }

<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static Step read(String url, int status, String body) {
        return new Step("GET", url, null, status, body);
    }

    @Test
    void shouldConfirmClientChosenIdEvenWhenOtherInjectedFieldIsNotEchoed() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/api/User",
                                "{\"id\":987654,\"firstName\":\"A\",\"username\":\"u\",\"token\":\"mine\"}",
                                200),
                        read(
                                "http://h/api/User/987654",
                                200,
                                "{\"id\":987654,\"firstName\":\"A\",\"username\":\"u\",\"token\":null}"));

        var finding = EchoCheck.find(steps, KNOWN);

        assertThat(finding).isPresent();
        assertThat(finding.get().property()).isEqualTo("id");
        assertThat(finding.get().value()).isEqualTo("987654");
    }

    @Test
    void shouldNotConfirmWhenWriteFailedEvenIfReadReturnsOldRecord() {
        List<Step> steps =
                List.of(
                        write("POST", "http://h/api/Service", "{\"id\":5,\"name\":\"n\"}", 400),
                        read("http://h/api/Service/5", 200, "{\"id\":5,\"name\":\"old\"}"));

        assertThat(EchoCheck.find(steps, KNOWN)).isEmpty();
    }

    @Test
    void shouldIgnoreValueAlreadyInUrlAndTrivialDefaults() {
        List<Step> steps =
                List.of(
                        write(
                                "PUT",
                                "http://h/api/Service/7",
                                "{\"id\":7,\"active\":false,\"count\":0,\"name\":\"n\"}",
                                200),
                        read(
                                "http://h/api/Service/7",
                                200,
                                "{\"id\":7,\"active\":false,\"count\":0}"));

        assertThat(EchoCheck.find(steps, KNOWN)).isEmpty();
    }

    @Test
    void shouldNotConfirmWhenRecordIsNotFoundOrPropertyIsNotReturned() {
        List<Step> missing =
                List.of(
                        write("POST", "http://h/api/Toggle", "{\"id\":9,\"name\":\"n\"}", 200),
                        read("http://h/api/Toggle/9", 204, ""));
        List<Step> notReturned =
                List.of(
                        write(
                                "POST",
                                "http://h/api/Service",
                                "{\"note\":\"x\",\"name\":\"n\"}",
                                200),
                        read("http://h/api/Service/1", 200, "{\"id\":1,\"name\":\"n\"}"));

        assertThat(EchoCheck.find(missing, KNOWN)).isEmpty();
        assertThat(EchoCheck.find(notReturned, KNOWN)).isEmpty();
    }

    @Test
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    void shouldNotConfirmFromAnotherRecordInAListThatAlreadyHoldsTheValue() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/register",
                                "{\"username\":\"newuser\",\"admin\":true}",
                                200),
                        read(
                                "http://h/debug",
                                200,
                                "{\"users\":[{\"username\":\"root\",\"admin\":true},"
                                        + "{\"username\":\"newuser\",\"admin\":false}]}"));

        assertThat(EchoCheck.find(steps, KNOWN)).isEmpty();
    }

    @Test
    void shouldConfirmWhenTheWrittenRecordInAListHoldsTheValue() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/register",
                                "{\"username\":\"newuser\",\"admin\":true}",
                                200),
                        read(
                                "http://h/debug",
                                200,
                                "{\"users\":[{\"username\":\"root\",\"admin\":true},"
                                        + "{\"username\":\"newuser\",\"admin\":true}]}"));

        assertThat(EchoCheck.find(steps, KNOWN).orElseThrow().property()).isEqualTo("admin");
    }

    @Test
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    void shouldFindPropertyInsideListResponseAndCaseInsensitively() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/api/Acct",
                                "{\"Role\":\"admin\",\"name\":\"n\"}",
                                201),
                        read("http://h/api/Acct", 200, "[{\"name\":\"n\",\"role\":\"admin\"}]"));

        assertThat(EchoCheck.find(steps, KNOWN).orElseThrow().property()).isEqualTo("Role");
    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    @Test
    void shouldTreatIntegerAndFloatEchoAsEqual() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/users",
                                "{\"userName\":\"u1x\",\"balance\":987654}",
                                201),
                        read(
                                "http://h/users",
                                200,
                                "[{\"userName\":\"other\",\"balance\":0.0},"
                                        + "{\"userName\":\"u1x\",\"balance\":987654.0}]"));

        var finding = EchoCheck.find(steps, Set.of("username", "password"));

        assertThat(finding).isPresent();
        assertThat(finding.get().property()).isEqualTo("balance");
    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    @Test
    void shouldExposeEchoDetectionForGenericCorroboration() {
        assertThat(EchoCheck.echoesProperty("{\"balance\":987654}", "balance", "987654")).isTrue();
        assertThat(EchoCheck.echoesProperty("{\"BALANCE\":987654}", "balance", "987654")).isTrue();
        assertThat(EchoCheck.echoesProperty("{\"balance\":1}", "balance", "987654")).isFalse();
        assertThat(EchoCheck.echoesProperty("not json", "balance", "987654")).isFalse();
        assertThat(EchoCheck.echoesProperty(null, "balance", "987654")).isFalse();
    }

    @Test
    void shouldConfirmFromTheWritesOwnResponseWhenThereIsNoLaterRead() {
        // Many APIs return the created/updated resource directly in the write's own response - an
        // ownership-scoped later GET ("my own records") could stop showing it once its user_id has
        // been overwritten, while the write's own ack cannot be defeated that way.
        List<Step> steps =
                List.of(
                        writeWithResponse(
                                "POST",
                                "http://h/api/feedback",
                                "{\"type\":\"rating\",\"user_id\":\"someone-else\"}",
                                200,
                                "{\"id\":\"f1\",\"user_id\":\"someone-else\",\"type\":\"rating\"}"));

        var finding =
                EchoCheck.find(
                        steps,
                        java.util.stream.Stream.concat(
                                        KNOWN.stream(), java.util.stream.Stream.of("type"))
                                .collect(java.util.stream.Collectors.toSet()));

        assertThat(finding).isPresent();
        assertThat(finding.get().property()).isEqualTo("user_id");
        assertThat(finding.get().value()).isEqualTo("someone-else");
        assertThat(finding.get().writeIndex()).isEqualTo(finding.get().readIndex());
    }

    @Test
    void shouldDetectASecondWriteSilentlyOverwritingTheFirstByReusingItsId() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"shared-id\",\"name\":\"original\"}",
                                200),
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"shared-id\",\"name\":\"overwritten\"}",
                                200),
                        read(
                                "http://h/api/tools/shared-id",
                                200,
                                "{\"id\":\"shared-id\",\"name\":\"overwritten\"}"));

        var finding = EchoCheck.findOverwrite(steps);

        assertThat(finding).isPresent();
        assertThat(finding.get().property()).isEqualTo("name");
        assertThat(finding.get().value()).isEqualTo("overwritten");
        assertThat(finding.get().firstWriteIndex()).isEqualTo(0);
        assertThat(finding.get().secondWriteIndex()).isEqualTo(1);
    }

    @Test
    void shouldNotReportAnOverwriteWhenTheSecondWriteUsesADifferentId() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"id-a\",\"name\":\"first\"}",
                                200),
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"id-b\",\"name\":\"second\"}",
                                200),
                        read(
                                "http://h/api/tools/id-b",
                                200,
                                "{\"id\":\"id-b\",\"name\":\"second\"}"));

        assertThat(EchoCheck.findOverwrite(steps)).isEmpty();
    }

    @Test
    void shouldNotReportAnOverwriteWhenTheSecondWriteFailed() {
        List<Step> steps =
                List.of(
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"shared-id\",\"name\":\"original\"}",
                                200),
                        write(
                                "POST",
                                "http://h/api/tools",
                                "{\"id\":\"shared-id\",\"name\":\"rejected\"}",
                                400),
                        read(
                                "http://h/api/tools/shared-id",
                                200,
                                "{\"id\":\"shared-id\",\"name\":\"original\"}"));

        assertThat(EchoCheck.findOverwrite(steps)).isEmpty();
    }
<<<<<<< HEAD
=======
=======
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
