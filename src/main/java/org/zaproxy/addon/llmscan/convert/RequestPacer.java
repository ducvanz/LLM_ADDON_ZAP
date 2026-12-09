package org.zaproxy.addon.llmscan.convert;

/** Enforces a shared minimum interval between outbound application HTTP requests. */
public final class RequestPacer {
    private static final long MIN_INTERVAL_MILLIS = 500L;
    private static long lastPermitMillis;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private RequestPacer() {}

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
