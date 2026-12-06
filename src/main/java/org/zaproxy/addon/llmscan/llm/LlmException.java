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
package org.zaproxy.addon.llmscan.llm;

/** Raised for transport, auth, or protocol-shape failures when calling an LLM endpoint. */
public class LlmException extends Exception {

    private static final long serialVersionUID = 1L;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public LlmException(String message) {
        super(message);
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public LlmException(String message, Throwable cause) {
        super(message, cause);
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    /** Failure reported by the endpoint with an HTTP status (and optional server retry hint). */
    public LlmException(String message, int statusCode, long retryAfterMillis) {
        super(message);
        this.statusCode = statusCode;
        this.retryAfterMillis = retryAfterMillis;
    }

    private int statusCode;
    private long retryAfterMillis = -1;

    // Chức năng: Trả về giá trị StatusCode.
    /** HTTP status of the failed call, or 0 when the failure was not an HTTP error. */
    public int getStatusCode() {
        return statusCode;
    }

    // Chức năng: Trả về giá trị RetryAfterMillis.
    /** Server hint (ms) of when a retry may succeed, or -1 if none was given. */
    public long getRetryAfterMillis() {
        return retryAfterMillis;
    }

    // Chức năng: Kiểm tra trạng thái Retryable.
    /** Rate limits, timeouts and transient server errors are worth retrying. */
    public boolean isRetryable() {
        return statusCode == 429 || statusCode == 408 || statusCode >= 500 || statusCode == 0;
    }
}
