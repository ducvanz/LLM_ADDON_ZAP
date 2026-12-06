package org.zaproxy.addon.llmscan;

import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.common.AbstractParam;
import org.zaproxy.addon.llmscan.llm.LlmApiConfig;
import org.zaproxy.addon.llmscan.llm.LlmEnvFile;

public final class LlmScanParam extends AbstractParam {

    private static final String BASE_KEY = "llmscan";
    // Legacy single-API keys (0.0.1 cũ) - giữ để migrate.
    private static final String ENDPOINT_KEY = BASE_KEY + ".endpoint";
    private static final String MODEL_KEY = BASE_KEY + ".model";
    private static final String API_KEY_KEY = BASE_KEY + ".apikey";
    private static final String TIMEOUT_KEY = BASE_KEY + ".timeout";
    // Multi-API keys mới: số lượng tùy ý do người dùng nhập.
    private static final String APIS_COUNT_KEY = BASE_KEY + ".apis.count";
    private static final String APIS_PREFIX = BASE_KEY + ".apis.";

    private final List<LlmApiConfig> apiConfigs = new ArrayList<>();
    private int timeoutSeconds = 90;

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    @Override
    protected void parse() {
        timeoutSeconds = getInt(TIMEOUT_KEY, timeoutSeconds);
        apiConfigs.clear();

        int count = 0;
        try {
            count = getConfig().getInt(APIS_COUNT_KEY, 0);
        } catch (Exception e) {
            count = 0;
        }
        for (int i = 0; i < count; i++) {
            String prefix = APIS_PREFIX + i + ".";
            String endpoint = getString(prefix + "endpoint", "");
            String model = getString(prefix + "model", "");
            String apiKey = getString(prefix + "apikey", "");
            if (!endpoint.isBlank() || !model.isBlank() || !apiKey.isBlank()) {
                apiConfigs.add(new LlmApiConfig(endpoint, model, apiKey));
            }
        }
        // File llmscan.env (nếu có) là nguồn cấu hình ưu tiên mỗi lần mở ZAP.
        List<LlmApiConfig> fromEnv = LlmEnvFile.loadDefault();
        if (!fromEnv.isEmpty()) {
            apiConfigs.clear();
            apiConfigs.addAll(fromEnv);
            return;
        }
        // Migrate từ bản cũ 1 API duy nhất nếu chưa có danh sách mới.
        if (apiConfigs.isEmpty()) {
            String endpoint = getString(ENDPOINT_KEY, "");
            String model = getString(MODEL_KEY, "");
            String apiKey = getString(API_KEY_KEY, "");
            if (!endpoint.isBlank() || !model.isBlank() || !apiKey.isBlank()) {
                apiConfigs.add(new LlmApiConfig(endpoint, model, apiKey));
            }
        }
    }

    // Chức năng: Kiểm tra trạng thái Configured.
    /** Đã cấu hình khi có ít nhất 1 API complete (endpoint+model+key đều non-blank). */
    public boolean isConfigured() {
        return apiConfigs.stream().anyMatch(LlmApiConfig::isComplete);
    }

    // Chức năng: Trả về giá trị ApiConfigs.
    /** Danh sách API (bản copy để tránh mutate trực tiếp). */
    public List<LlmApiConfig> getApiConfigs() {
        List<LlmApiConfig> copy = new ArrayList<>();
        for (LlmApiConfig c : apiConfigs) {
            copy.add(c.copy());
        }
        return copy;
    }

    // Chức năng: Cập nhật giá trị ApiConfigs.
    /** Ghi đè toàn bộ danh sách API và persist. */
    public void setApiConfigs(List<LlmApiConfig> configs) {
        apiConfigs.clear();
        if (configs != null) {
            for (LlmApiConfig c : configs) {
                if (c != null) {
                    apiConfigs.add(c.copy());
                }
            }
        }
        persistApiConfigs();
    }

    // Chức năng: Trả về giá trị UsableApiConfigs.
    /** Chỉ các API complete (dùng được để xoay vòng). */
    public List<LlmApiConfig> getUsableApiConfigs() {
        List<LlmApiConfig> usable = new ArrayList<>();
        for (LlmApiConfig c : apiConfigs) {
            if (c != null && c.isComplete()) {
                usable.add(c.copy());
            }
        }
        return usable;
    }

    // Chức năng: Nạp hoặc lưu cấu hình, dữ liệu.
    private void persistApiConfigs() {
        getConfig().setProperty(APIS_COUNT_KEY, apiConfigs.size());
        for (int i = 0; i < apiConfigs.size(); i++) {
            String prefix = APIS_PREFIX + i + ".";
            LlmApiConfig c = apiConfigs.get(i);
            getConfig().setProperty(prefix + "endpoint", c.getEndpoint());
            getConfig().setProperty(prefix + "model", c.getModel());
            getConfig().setProperty(prefix + "apikey", c.getApiKey());
        }
        // Đồng bộ legacy keys với entry đầu tiên để tương thích ngược.
        if (!apiConfigs.isEmpty()) {
            getConfig().setProperty(ENDPOINT_KEY, apiConfigs.get(0).getEndpoint());
            getConfig().setProperty(MODEL_KEY, apiConfigs.get(0).getModel());
            getConfig().setProperty(API_KEY_KEY, apiConfigs.get(0).getApiKey());
        }
    }

    // ---- Backward-compat: single API = entry đầu tiên ----

    // Chức năng: Trả về giá trị Endpoint.
    public String getEndpoint() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getEndpoint();
    }

    // Chức năng: Cập nhật giá trị Endpoint.
    public void setEndpoint(String v) {
        ensureFirst();
        apiConfigs.get(0).setEndpoint(v);
        getConfig().setProperty(ENDPOINT_KEY, v);
        persistApiConfigs();
    }

    // Chức năng: Trả về giá trị Model.
    public String getModel() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getModel();
    }

    // Chức năng: Cập nhật giá trị Model.
    public void setModel(String v) {
        ensureFirst();
        apiConfigs.get(0).setModel(v);
        getConfig().setProperty(MODEL_KEY, v);
        persistApiConfigs();
    }

    // Chức năng: Trả về giá trị ApiKey.
    public String getApiKey() {
        return apiConfigs.isEmpty() ? "" : apiConfigs.get(0).getApiKey();
    }

    // Chức năng: Cập nhật giá trị ApiKey.
    public void setApiKey(String v) {
        ensureFirst();
        apiConfigs.get(0).setApiKey(v);
        getConfig().setProperty(API_KEY_KEY, v);
        persistApiConfigs();
    }

    // Chức năng: Đảm bảo luôn có cấu hình API đầu tiên để chỉnh sửa.
    private void ensureFirst() {
        if (apiConfigs.isEmpty()) {
            apiConfigs.add(new LlmApiConfig());
        }
    }

    // Chức năng: Trả về giá trị TimeoutSeconds.
    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    // Chức năng: Cập nhật giá trị TimeoutSeconds.
    public void setTimeoutSeconds(int v) {
        timeoutSeconds = v;
        getConfig().setProperty(TIMEOUT_KEY, v);
    }
}
