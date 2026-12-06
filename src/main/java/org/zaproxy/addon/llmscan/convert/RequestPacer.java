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

/** Enforces a shared minimum interval between outbound application HTTP requests. */
public final class RequestPacer {
    private static final long MIN_INTERVAL_MILLIS = 500L;
    private static long lastPermitMillis;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private RequestPacer() {}

    // Chức năng: Chờ lượt gửi tiếp theo để giữ khoảng cách request theo pacing.
    /** Waits until at least 500 ms have elapsed since the previous request was permitted. */
    public static synchronized void awaitPermit() throws InterruptedException {
        long now = System.currentTimeMillis();
        long remaining = MIN_INTERVAL_MILLIS - (now - lastPermitMillis);
        if (remaining > 0) {
            try {
                Thread.sleep(remaining);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
            }
        }
        lastPermitMillis = System.currentTimeMillis();
    }
}
