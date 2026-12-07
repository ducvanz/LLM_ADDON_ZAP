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
package org.zaproxy.addon.llmscan;

/** Coordinates pause and stop requests at safe scan checkpoints. */
public final class ScanControl {

    private boolean paused;
    private boolean stopped;

    // Chức năng: Chờ IfRunning sẵn sàng trước khi tiếp tục.
    public synchronized boolean awaitIfRunning() {
        while (paused && !stopped) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                stopped = true;
            }
        }
        return !stopped;
    }

    // Chức năng: Đổi trạng thái giữa tạm dừng và tiếp tục scan.
    public synchronized boolean togglePaused() {
        if (stopped) {
            return false;
        }
        paused = !paused;
        if (!paused) {
            notifyAll();
        }
        return paused;
    }

    // Chức năng: Điều khiển trạng thái hoạt động của thành phần.
    public synchronized void stop() {
        stopped = true;
        paused = false;
        notifyAll();
    }

    // Chức năng: Kiểm tra trạng thái Stopped.
    public synchronized boolean isStopped() {
        return stopped;
    }
}
