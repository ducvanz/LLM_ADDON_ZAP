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

    public synchronized void stop() {
        stopped = true;
        paused = false;
        notifyAll();
    }

    public synchronized boolean isStopped() {
        return stopped;
    }
}
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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

    public synchronized void stop() {
        stopped = true;
        paused = false;
        notifyAll();
    }

    public synchronized boolean isStopped() {
        return stopped;
    }
}
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
