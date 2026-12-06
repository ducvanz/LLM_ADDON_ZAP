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

import java.util.Collection;
import java.util.regex.Pattern;

/**
 * Decides whether a confirmed "privilege" mass-assignment finding is real.
 *
 * <p>Reading back {@code {"role":"admin"}} only shows that the server stored or echoed the value;
 * many servers keep the real permission elsewhere, so the account stays unprivileged. A finding
 * about a privilege property is therefore corroborated by repeating, with the scenario's own
 * credentials, a read that the scan already saw denied (HTTP 401/403) for an ordinary user: if it
 * is still denied the finding is downgraded, if it now succeeds the privilege is real.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class PrivilegeCorroboration {

    private static final Pattern PRIVILEGE =
            Pattern.compile(
                    "(?i)(^|[^a-z])(role|roles|admin|is_?admin|superuser|is_?staff|privileges?"
                            + "|permissions?|scopes?|is_?superuser)([^a-z]|$)");

    /** How a corroboration attempt ended. */
    public enum Verdict {
        /** A previously denied read now succeeds: the privilege change took effect. */
        EFFECTIVE,
        /** Every previously denied read is still denied: the value was only reflected. */
        STILL_DENIED,
        /** Nothing to compare against, or the answers say nothing. */
        UNKNOWN
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private PrivilegeCorroboration() {}

    // Chức năng: Kiểm tra trạng thái PrivilegeClaim.
    /** True when the claim, or a property the scenario injected, is about privileges. */
    public static boolean isPrivilegeClaim(String matching, Collection<String> injectedProperties) {
        if (matching != null && PRIVILEGE.matcher(matching).find()) {
            return true;
        }
        return injectedProperties != null
                && injectedProperties.stream().anyMatch(p -> PRIVILEGE.matcher(p).find());
    }

    // Chức năng: Xử lý bước verdict trong lớp PrivilegeCorroboration.
    /** Verdict from the HTTP statuses the previously denied reads returned this time. */
    public static Verdict verdict(Collection<Integer> statuses) {
        if (statuses == null || statuses.isEmpty()) {
            return Verdict.UNKNOWN;
        }
        if (statuses.stream().anyMatch(s -> s >= 200 && s < 300)) {
            return Verdict.EFFECTIVE;
        }
        return statuses.stream().allMatch(s -> s == 401 || s == 403)
                ? Verdict.STILL_DENIED
                : Verdict.UNKNOWN;
    }
}
