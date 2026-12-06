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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Dataset-independent corroboration for a Mass Assignment finding whose only evidence is "the
 * injected value was read back unchanged" (an echo).
 *
 * <p>Some write endpoints store or reflect whatever JSON object they are sent, including property
 * names that are not part of the resource's model at all (a free-form key-value store, a debug
 * endpoint, a template/metadata blob). On such an endpoint, reading an injected property back
 * proves nothing: a name nobody ever declared would come back the same way. The check is to repeat
 * the same write with one more property added - a name and value that cannot possibly be a real
 * field of any API - and read it back the same way. If the decoy comes back too, the endpoint
 * echoes arbitrary input and the original finding is not evidence of anything; if it does not, the
 * original property really was accepted and stored as itself, which a blind echo could not explain.
 *
 * <p>Works for any property category (privilege, financial, identity, ownership, state) and any
 * application, because it never assumes what a legitimate field looks like - only that a name built
 * to be impossible to collide with one is not supposed to come back.
 *
 * <p>Pure logic (JSON body manipulation); sending the decoy request is done by the caller.
 */
public final class DecoyCorroboration {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** How the decoy came back. */
    public enum Verdict {
        /** The decoy property was read back too: the endpoint echoes arbitrary input. */
        ECHOED,
        /** The decoy property was absent: the originally injected property is real evidence. */
        NOT_ECHOED,
        /** Could not be tested (body not a JSON object, or the decoy write itself was rejected). */
        INCONCLUSIVE
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private DecoyCorroboration() {}

    // Chức năng: Tạo tên decoy để phân biệt dữ liệu thật với dữ liệu đối chứng.
    /** A property name no real schema declares, unique to this check. */
    public static String decoyName(String seed) {
        return "llmscan_decoy_" + seed;
    }

    // Chức năng: Tạo giá trị decoy dùng làm dữ liệu đối chứng.
    /** The value sent under {@link #decoyName(String)}. */
    public static String decoyValue(String seed) {
        return "zz-decoy-" + seed;
    }

    // Chức năng: Thêm dữ liệu được chỉ định vào cấu trúc đang quản lý.
    /**
     * Adds the decoy field to a JSON object write body, keeping every field the scenario already
     * sends (a required field must still be present for the decoy write to be accepted on its own
     * merits).
     *
     * @return the body with the decoy field added, or {@code null} when {@code body} is not a JSON
     *     object (an array or scalar payload cannot be decoy-tested this way; the caller must then
     *     treat the result as {@link Verdict#INCONCLUSIVE}, never as grounds to downgrade)
     */
    public static String addDecoyField(String body, String name, String value) {
        if (body == null) {
            return null;
        }
        try {
            JsonNode node = MAPPER.readTree(body);
            if (!(node instanceof ObjectNode object)) {
                return null;
            }
            object.put(name, value);
            return MAPPER.writeValueAsString(object);
        } catch (JsonProcessingException | LinkageError e) {
            return null;
        }
    }
}
