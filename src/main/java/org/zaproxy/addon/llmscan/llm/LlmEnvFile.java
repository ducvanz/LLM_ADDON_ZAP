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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/**
 * Đọc file {@code llmscan.env} chứa endpoint, model và danh sách API key để mỗi lần mở ZAP đều có
 * sẵn cấu hình.
 *
 * <p>Định dạng (mỗi dòng {@code KEY=VALUE}, {@code #} là comment):
 *
 * <pre>
 * LLMSCAN_ENDPOINT=https://...
 * LLMSCAN_MODEL=model-name
 * LLMSCAN_API_KEY=key1
 * LLMSCAN_API_KEY=key2
 * </pre>
 *
 * Mỗi API key tạo ra một {@link LlmApiConfig} dùng chung endpoint và model.
 */
public final class LlmEnvFile {

    public static final String FILE_NAME = "llmscan.env";
    public static final String PATH_PROPERTY = "LLMSCAN_ENV_FILE";

    static final String ENDPOINT = "LLMSCAN_ENDPOINT";
    static final String MODEL = "LLMSCAN_MODEL";
    static final String API_KEY = "LLMSCAN_API_KEY";

    private static final Logger LOGGER = LogManager.getLogger(LlmEnvFile.class);

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private LlmEnvFile() {}

    // Chức năng: Nạp hoặc lưu cấu hình, dữ liệu.
    /** Tìm và đọc file env ở các vị trí mặc định; rỗng nếu không có file hoặc không có API nào. */
    public static List<LlmApiConfig> loadDefault() {
        return candidates()
                .filter(Files::isRegularFile)
                .findFirst()
                .map(LlmEnvFile::load)
                .orElseGet(List::of);
    }

    // Chức năng: Kiểm tra khả năng didates.
    static Stream<Path> candidates() {
        String override =
                Optional.ofNullable(System.getenv(PATH_PROPERTY))
                        .orElse(System.getProperty(PATH_PROPERTY));
        Stream<Path> explicit =
                override == null || override.isBlank()
                        ? Stream.empty()
                        : Stream.of(Path.of(override));
        return Stream.concat(
                explicit,
                Stream.of(
                        Path.of(Constant.getZapHome(), FILE_NAME),
                        Path.of(System.getProperty("user.dir"), FILE_NAME),
                        Path.of(System.getProperty("user.home"), ".ZAP", FILE_NAME)));
    }

    // Chức năng: Nạp hoặc lưu cấu hình, dữ liệu.
    static List<LlmApiConfig> load(Path file) {
        try {
            return parse(Files.readAllLines(file));
        } catch (IOException e) {
            LOGGER.warn("Could not read {}: {}", file, e.getMessage());
            return List.of();
        }
    }

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    static List<LlmApiConfig> parse(List<String> lines) {
        String endpoint = "";
        String model = "";
        List<String> keys = new ArrayList<>();
        for (String raw : lines) {
            String line = raw.strip();
            int eq = line.indexOf('=');
            if (line.isEmpty() || line.startsWith("#") || eq <= 0) {
                continue;
            }
            String name = line.substring(0, eq).strip();
            String value = line.substring(eq + 1).strip();
            switch (name) {
                case ENDPOINT -> endpoint = value;
                case MODEL -> model = value;
                case API_KEY -> {
                    if (!value.isEmpty()) {
                        keys.add(value);
                    }
                }
                default -> {}
            }
        }
        final String ep = endpoint;
        final String md = model;
        return keys.stream().map(k -> new LlmApiConfig(ep, md, k)).toList();
    }
}
