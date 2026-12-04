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

<<<<<<< HEAD
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.View;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.alert.BolaAlert;
import org.zaproxy.addon.llmscan.alert.MassAssignmentAlert;
import org.zaproxy.addon.llmscan.confirm.LlmVerifier;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.confirm.ResponseMatcher;
import org.zaproxy.addon.llmscan.llm.LlmClient;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Feeds the parsed, validated requests into ZAP so they show up in History / Sites Tree and become
 * available to Active Scan, the Requester, Fuzzer, etc - exactly like manually browsed traffic
 * would.
 *
<<<<<<< HEAD
 * <p>Version mới: xác nhận lỗ hổng bằng LLM lần 2. Mỗi verification request mang chuỗi {@code
 * matching} mô tả cách match (do LLM lần 1 sinh ra, ví dụ "Kiểm tra tài khoản test1@gmail.com có
 * trạng thái admin=true"). Sau khi nhận response thực tế, hệ thống gọi LLM lần 2 với (matching +
 * response); LLM lần 2 chỉ trả về {@code true} hoặc {@code fail}. Toàn bộ raw text LLM (cả lần 1
 * lẫn lần 2) đều được in ra Output tab.
 *
 * <p>Legacy manual matching (map field -&gt; expected) vẫn được giữ làm fallback khi request không
 * có chuỗi matching, để tương thích ngược.
=======
 * <p>Every request is sent via {@link HttpSender} to actually transmit it to the target server and
 * receive a response, then added to History / Sites Tree. Every request is tagged with its sequence
 * name so consecutive/related requests stay identifiable and groupable after import.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
 */
public final class HistoryImporter {

    private static final Logger LOGGER = LogManager.getLogger(HistoryImporter.class);

    private HistoryImporter() {}

    /**
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
     * Imports a request sequence by actually sending each request to the target server, then adding
     * the request+response to ZAP History and Sites Tree.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
     *
     * @param sequence the sequence of requests to import
     * @return the number of requests successfully imported
     */
    public static int importSequence(RequestSequence sequence) {
<<<<<<< HEAD
        return importSequenceWithCache(sequence, new RequestCache());
    }

    /**
     * Imports a request sequence using the provided cache. Each request is resolved against the
     * cache before sending, and the response is extracted into the cache afterwards. This allows
     * cross-sequence data sharing when the same cache is reused across multiple sequences.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(RequestSequence sequence, RequestCache cache) {
        return importSequenceWithCache(sequence, cache, null, null);
    }

    /**
     * Imports a request sequence using the provided cache and additionally evaluates every request
     * that declares a criterion, appending a {@link MatchReport} for each. A report whose {@link
     * MatchReport#isConfirmed()} is {@code true} confirms the vulnerability.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @param confirmations if non-{@code null}, each evaluated match request is appended here
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(
            RequestSequence sequence, RequestCache cache, List<MatchReport> confirmations) {
        return importSequenceWithCache(sequence, cache, confirmations, null);
    }

    /**
     * Legacy overload (không có LLM verifier): request có chuỗi matching sẽ được báo là chưa xác
     * nhận được (cần verifier), request legacy vẫn match thủ công như cũ.
     */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType) {
        return importSequenceWithCache(sequence, cache, confirmations, vulnType, null, 90);
    }

    /**
     * Imports a request sequence using the provided cache and a rotating LLM client for 2nd-step
     * verification.
     *
     * <p>Khi request có chuỗi {@code matching} (version mới), hệ thống gọi LLM lần 2 qua {@code
     * verifyClient} (xoay vòng N API) để lấy verdict true/fail. Khi không có verifier, matching mới
     * không thể xác nhận và được ghi nhận là NOT CONFIRMED.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @param confirmations if non-{@code null}, each evaluated match request is appended here
     * @param vulnType the vulnerability type being tested (may be {@code null})
     * @param verifyClient rotating LLM client for 2nd-step verify (may be {@code null})
     * @param verifyTimeoutSeconds timeout cho mỗi LLM verify call
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds) {
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
        int imported = 0;
        Session session = Model.getSingleton().getSession();
        ExtensionHistory extHistory =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionHistory.class);

        HttpSender sender = null;
        try {
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
            sender =
                    new HttpSender(
                            Model.getSingleton().getOptionsParam().getConnectionParam(),
                            true,
                            HttpSender.MANUAL_REQUEST_INITIATOR);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
        } catch (Exception e) {
            LOGGER.warn("Could not create HttpSender, requests will be added without response", e);
            output(
                    "[llmscan] Warning: Could not create HttpSender - requests will have no response");
        }

<<<<<<< HEAD
        int step = 0;
        for (HttpRequestSpec spec : sequence.getRequests()) {
            step++;
            try {
                spec.resolvePlaceholders(cache.entries());

                List<String> unresolved = spec.getUnresolvedPlaceholders();
                if (!unresolved.isEmpty()) {
                    LOGGER.warn(
                            "[{}] Unresolved placeholders: {} in {} {} - SKIPPING request",
                            sequence.getName(),
                            unresolved,
                            spec.getMethod(),
                            spec.getUrl());
                    output(
                            "[llmscan] Skipped (unresolved placeholders): "
                                    + unresolved
                                    + " in "
                                    + spec.getMethod()
                                    + " "
                                    + spec.getUrl());
                    continue;
                }

                LOGGER.debug(
                        "[{}] {}/{} {} {}",
                        sequence.getName(),
                        step,
                        sequence.getRequests().size(),
                        spec.getMethod(),
                        spec.getUrl());
                output(
                        "[llmscan] Executing "
                                + sequence.getName()
                                + " step "
                                + step
                                + ": "
                                + spec.getMethod()
                                + " "
                                + spec.getUrl());

=======
        for (HttpRequestSpec spec : sequence.getRequests()) {
            try {
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                HttpMessage msg = HttpMessageFactory.toHttpMessage(spec);

                if (sender != null) {
                    try {
                        sender.sendAndReceive(msg, false);
<<<<<<< HEAD
                        String responseBody = readResponseBody(msg);
                        if (responseBody != null && !responseBody.isBlank()) {
                            cache.extractFromResponse(responseBody, spec.getExtract());
                            LOGGER.debug(
                                    "[{}] Response cached, cache size: {}",
                                    sequence.getName(),
                                    cache.size());
                        } else {
                            LOGGER.warn(
                                    "[{}] Response body empty (header={}, bodyLen={}) for {} {}",
                                    sequence.getName(),
                                    msg.getResponseHeader() != null
                                            ? msg.getResponseHeader().toString()
                                            : "null-header",
                                    msg.getResponseBody() != null
                                            ? msg.getResponseBody().length()
                                            : -1,
                                    spec.getMethod(),
                                    spec.getUrl());
                        }
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                    } catch (Exception e) {
                        LOGGER.warn(
                                "Failed to send {} {}: {}",
                                spec.getMethod(),
                                spec.getUrl(),
                                e.getMessage());
                        output(
                                "[llmscan] Send FAILED: "
                                        + spec.getMethod()
                                        + " "
                                        + spec.getUrl()
                                        + " - "
                                        + e.getMessage());
                    }
                }

<<<<<<< HEAD
                // Snapshot response NGAY sau send để verify dùng đúng body UI thấy.
                String snapBody = readResponseBody(msg);
                int snapStatus = readStatusCode(msg);
                Map<String, String> snapHeaders = extractResponseHeaders(msg);
                LOGGER.debug(
                        "[{}] Snapshot for verify: status={} bodyLen={} headers={} for {}",
                        sequence.getName(),
                        snapStatus,
                        snapBody != null ? snapBody.length() : -1,
                        snapHeaders.size(),
                        spec.getMethod() + " " + spec.getUrl());

                MatchReport report =
                        evaluateMatch(
                                spec,
                                sequence.getName(),
                                msg,
                                snapBody,
                                snapStatus,
                                snapHeaders,
                                confirmations,
                                verifyClient,
                                verifyTimeoutSeconds);

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                HistoryReference ref =
                        new HistoryReference(session, HistoryReference.TYPE_ZAP_USER, msg);

                if (sequence.getName() != null) {
                    ref.addTag("llmscan:" + sequence.getName());
                }

                if (extHistory != null) {
                    extHistory.addHistory(ref);
                }
                session.getSiteTree().addPath(ref, msg);

<<<<<<< HEAD
                raiseConfirmedAlert(msg, ref, report, vulnType);

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                imported++;
            } catch (HttpMalformedHeaderException | DatabaseException e) {
                LOGGER.warn("Skipping request that ZAP could not accept: {}", spec, e);
                output("[llmscan] Skipped (malformed): " + spec);
            }
        }
        return imported;
    }

<<<<<<< HEAD
    /**
     * Đánh giá xác nhận: ưu tiên flow LLM 2 bước (chuỗi matching), fallback legacy manual khi không
     * có matching.
     *
     * @return the evaluation report, or {@code null} if the request declared no criterion
     */
    private static MatchReport evaluateMatch(
            HttpRequestSpec spec,
            String sequenceName,
            HttpMessage msg,
            String responseBody,
            int actualStatus,
            Map<String, String> actualHeaders,
            List<MatchReport> confirmations,
            LlmClient verifyClient,
            int verifyTimeoutSeconds) {
        if (!spec.hasMatchCriteria()) {
            return null;
        }
        String requestLabel = spec.getMethod() + " " + spec.getUrl();
        if (actualHeaders == null) {
            actualHeaders = new LinkedHashMap<>();
        }

        // ---- Version mới: LLM verify lần 2 từ chuỗi matching ----
        if (spec.hasMatching()) {
            String matching = spec.getMatching();
            if (verifyClient == null) {
                LOGGER.warn(
                        "No LLM verifier available, matching cannot be confirmed: {}", matching);
                MatchReport report =
                        MatchReport.forLlmVerify(sequenceName, requestLabel, matching, "", false);
                logMatchResult(report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            }
            try {
                LlmVerifier.VerifyResult vr =
                        LlmVerifier.verify(
                                verifyClient,
                                matching,
                                requestLabel,
                                actualStatus,
                                actualHeaders,
                                responseBody,
                                verifyTimeoutSeconds);
                // Output đúng luồng: 1 dòng request + 1 dòng response nguyên bản của lần call 2.
                String apiTag = apiTag(verifyClient);
                output("[llmscan] request:" + apiTag + vr.getUserPrompt());
                String raw = vr.getRawResponse();
                output(
                        "[llmscan] response:"
                                + apiTag
                                + (raw == null ? "null" : raw)
                                + " (len="
                                + (raw == null ? -1 : raw.length())
                                + ")");
                MatchReport report =
                        MatchReport.forLlmVerify(
                                sequenceName,
                                requestLabel,
                                matching,
                                vr.getRawResponse(),
                                vr.isConfirmed());
                LOGGER.warn(
                        "[llmscan] {}: {}",
                        vr.isConfirmed() ? "MATCH CONFIRMED" : "MATCH NOT CONFIRMED",
                        report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            } catch (Exception e) {
                LOGGER.warn("LLM verify call failed: {}", e.getMessage(), e);
                // In nguyên bản lỗi provider (đã kèm rawBody/finish_reason) ra response.
                output("[llmscan] response:" + apiTag(verifyClient) + "FAILED: " + e.getMessage());
                MatchReport report =
                        MatchReport.forLlmVerify(sequenceName, requestLabel, matching, "", false);
                logMatchResult(report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            }
        }

        // ---- Legacy fallback: matching thủ công ----
        MatchReport report =
                ResponseMatcher.evaluate(
                        responseBody,
                        actualStatus,
                        actualHeaders,
                        spec.getMatch(),
                        spec.getMatchStatus(),
                        spec.getMatchHeaders(),
                        sequenceName,
                        requestLabel);
        logMatchResult(report);
        if (confirmations != null) {
            confirmations.add(report);
        }
        return report;
    }

    /**
     * Raises the add-on's alert that corresponds to the vulnerability being tested when the request
     * was confirmed by the existing match evaluation. A confirmed match always raises an alert, so
     * the add-on's "warning flag" is turned on as soon as the LLM-declared match criteria are
     * satisfied by a real response.
     */
    private static void raiseConfirmedAlert(
            HttpMessage msg, HistoryReference ref, MatchReport report, VulnerabilityType vulnType) {
        if (report == null || !report.isConfirmed()) {
            return;
        }
        String evidence = buildEvidence(report);
        String otherInfo = buildOtherInfo(report);
        if (vulnType == VulnerabilityType.BOLA) {
            BolaAlert.raise(msg, ref, evidence, otherInfo);
        } else if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
            MassAssignmentAlert.raise(msg, ref, evidence, otherInfo);
        }
    }

    private static String buildEvidence(MatchReport report) {
        if (report.isLlmVerified()) {
            String raw = report.getVerifierRaw();
            if (raw != null && !raw.isBlank()) {
                return raw.length() > 500 ? raw.substring(0, 500) : raw;
            }
            return report.getMatching() == null ? "" : report.getMatching();
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : report.getActual().entrySet()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(entry.getKey()).append('=').append(entry.getValue());
        }
        if (sb.length() == 0 && report.getActualStatus() != null) {
            sb.append("status=").append(report.getActualStatus());
        }
        return sb.toString();
    }

    private static String buildOtherInfo(MatchReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("Sequence: ").append(report.getSequenceName()).append(System.lineSeparator());
        sb.append("Request: ").append(report.getRequestLabel()).append(System.lineSeparator());
        if (report.isLlmVerified()) {
            sb.append("Matching: ").append(report.getMatching()).append(System.lineSeparator());
            sb.append("LLM verify raw (lần 2): ")
                    .append(report.getVerifierRaw())
                    .append(System.lineSeparator());
            sb.append("Verdict: ")
                    .append(report.isConfirmed() ? "true" : "fail")
                    .append(System.lineSeparator());
            return sb.toString();
        }
        if (!report.getActual().isEmpty()) {
            sb.append("Matched body fields: ")
                    .append(report.getActual())
                    .append(System.lineSeparator());
        }
        if (report.getActualStatus() != null) {
            sb.append("Matched status: ")
                    .append(report.getActualStatus())
                    .append(System.lineSeparator());
        }
        if (!report.getActualHeaders().isEmpty()) {
            sb.append("Matched headers: ")
                    .append(report.getActualHeaders())
                    .append(System.lineSeparator());
        }
        return sb.toString();
    }

    /**
     * Logs the whole match result with the declared criteria and the matching evidence, both to the
     * log file and the Output panel (via {@link #output(String)}). Confirmed matches are logged as
     * warnings, not confirmed as info.
     */
    private static void logMatchResult(MatchReport report) {
        String line =
                "[llmscan] "
                        + (report.isConfirmed() ? "MATCH CONFIRMED" : "MATCH NOT CONFIRMED")
                        + ": "
                        + report;
        if (report.isConfirmed()) {
            LOGGER.warn(line);
        } else {
            LOGGER.info(line);
        }
        output(line);
    }

    /**
     * Collects the response headers into a map keyed by lower-cased header name (first value wins),
     * so header matching is case-insensitive.
     */
    private static Map<String, String> extractResponseHeaders(HttpMessage msg) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (msg.getResponseHeader() != null) {
            for (HttpHeaderField field : msg.getResponseHeader().getHeaders()) {
                headers.putIfAbsent(field.getName().toLowerCase(), field.getValue());
            }
        }
        return headers;
    }

    private static String formatHeaders(Map<String, String> headers) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(e.getKey()).append(": ").append(e.getValue());
        }
        return sb.toString();
    }

    /**
     * Nhãn API vừa dùng cho lần call 2, ví dụ "[API 2/2] ", rỗng nếu không phải rotating client.
     */
    private static String apiTag(LlmClient verifyClient) {
        try {
            if (verifyClient instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                int size = rotating.size();
                int last = rotating.getLastUsedIndex();
                if (last >= 0) {
                    return "[API " + (last + 1) + "/" + size + "] ";
                }
            }
        } catch (Exception e) {
            LOGGER.debug("apiTag failed: {}", e.getMessage());
        }
        return "";
    }

    /**
     * Đọc body từ {@code HttpMessage} theo nhiều fallback. Nguyên nhân empty thường gặp: {@code
     * getResponseBody().toString()} rỗng nhưng bytes vẫn có (charset khác), hoặc body chỉ có sau
     * khi sender điền đầy đủ. Hàm này thử toString trước, rồi tới bytes UTF-8.
     */
    private static String readResponseBody(HttpMessage msg) {
        try {
            if (msg == null || msg.getResponseBody() == null) {
                return "";
            }
            String s = msg.getResponseBody().toString();
            if (s != null && !s.isEmpty()) {
                return s;
            }
            try {
                byte[] bytes = msg.getResponseBody().getBytes();
                if (bytes != null && bytes.length > 0) {
                    return new String(bytes, StandardCharsets.UTF_8);
                }
            } catch (Exception e) {
                LOGGER.debug("Fallback getBytes failed: {}", e.getMessage());
            }
            return s == null ? "" : s;
        } catch (Exception e) {
            LOGGER.debug("readResponseBody failed: {}", e.getMessage());
            return "";
        }
    }

    private static int readStatusCode(HttpMessage msg) {
        try {
            if (msg != null && msg.getResponseHeader() != null) {
                return msg.getResponseHeader().getStatusCode();
            }
        } catch (Exception e) {
            LOGGER.debug("readStatusCode failed: {}", e.getMessage());
        }
        return 0;
    }

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
            }
        } catch (Exception e) {
            LOGGER.debug("Could not write to Output panel: {}", e.getMessage());
        }
    }
}
