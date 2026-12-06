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
