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
package org.zaproxy.addon.llmscan.parser;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Groups request properties by what an over-posted value would let an attacker change, so probes
 * and LLM scenarios can be spread over all groups instead of piling onto privilege flags.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public enum PropertyCategory {
    /** admin, role, permission, scope... */
    PRIVILEGE("privilege/role"),
    /** boolean or verified/approved/active/premium style flags and workflow state. */
    STATE("workflow state and flags"),
    /** balance, credit, price, amount, quota... */
    FINANCIAL("financial values"),
    /** owner, tenant, organisation, account, plan, group. */
    OWNERSHIP("ownership and tenancy"),
    /** id, user_id, created_by, created_at... */
    IDENTITY("identifiers and audit fields"),
    /** anything else. */
    OTHER("other");

    private static final Pattern PRIVILEGE_NAME =
            Pattern.compile("(?i).*(admin|role|permission|privilege|superuser|staff|scope).*");
    private static final Pattern FLAG_NAME =
            Pattern.compile(
                    "(is|has|can)([_-][A-Za-z0-9_]+|[A-Z][A-Za-z0-9]*)"
                            + "|(?i:.*(verified|approved|active|enabled|banned|premium|vip|trusted).*)");
    private static final Pattern MONEY_NAME =
            Pattern.compile(
                    "(?i).*(balance|credit|price|amount|discount|limit|quota|fee|points|salary"
                            + "|cost).*");
    private static final Pattern OWNERSHIP_NAME =
            Pattern.compile("(?i).*(owner|tenant|org|account|plan|tier|level|group).*");
    private static final Pattern IDENTITY_NAME =
            Pattern.compile(
                    "(?i)(id|uuid|guid|.*[_-]id|created_?by|updated_?by|author|creator"
                            + "|created_?at|updated_?at)|(?-i:.*[a-z]Id)");
    private static final Pattern ACTOR_IDENTITY_NAME =
            Pattern.compile(
                    "(?i).*(user_?id|owner_?id|author_?id|created_?by|submitted_?by|assigned_?to"
                            + "|uploaded_?by|reviewer_?id|approved_?by|modified_?by|updated_?by"
                            + "|requested_?by|posted_?by).*");

    private final String label;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    PropertyCategory(String label) {
        this.label = label;
    }

    // Chức năng: Xác định mức ưu tiên hoặc nhãn phân loại.
    /** Human readable name used in prompts and logs. */
    public String label() {
        return label;
    }

    // Chức năng: Xác định mức ưu tiên hoặc nhãn phân loại.
    /** Lower is probed earlier; {@link #OTHER} is 9 and is never probed. */
    public int priority() {
        return this == OTHER ? 9 : ordinal();
    }

    // Chức năng: Kiểm tra trạng thái ActorIdentity.
    /**
     * Whether {@code name} looks like it records WHO performed or owns this specific record (e.g.
     * {@code user_id}, {@code author_id}, {@code submitted_by}), as opposed to a plain reference to
     * some other resource (e.g. {@code model_id}, {@code category_id}). The former is the
     * strongest, most dataset-independent Mass Assignment signal there is: a client that can set it
     * can make the record say it was created or owned by someone else (identity spoofing), while
     * the latter is usually just a legitimate selector and rarely security-relevant on its own.
     * Used to rank candidates within the same {@link PropertyCategory}, never to change the
     * category itself.
     */
    public static boolean isActorIdentity(String name) {
        return ACTOR_IDENTITY_NAME.matcher(name).matches();
    }

    // Chức năng: Xử lý bước of trong lớp PropertyCategory.
    /** Category of a property given its declared type (may be empty). */
    public static PropertyCategory of(String name, String type) {
        String lowerType = type == null ? "" : type.toLowerCase(Locale.ROOT);
        if (PRIVILEGE_NAME.matcher(name).matches()) {
            return PRIVILEGE;
        }
        if (lowerType.startsWith("boolean") || FLAG_NAME.matcher(name).matches()) {
            return STATE;
        }
        if (MONEY_NAME.matcher(name).matches()) {
            return FINANCIAL;
        }
        if (OWNERSHIP_NAME.matcher(name).matches()) {
            return OWNERSHIP;
        }
        return IDENTITY_NAME.matcher(name).matches() ? IDENTITY : OTHER;
    }
}
