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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Deterministic part of the BOLA verdict: a finding is only about another user's object when the
 * request that shows it carries a different credential than a request that earlier wrote in the
 * same scenario (the one that created the object), or when the application uses no credential at
 * all. Reading one's own object, or confirming a check that merely says the caller's own token
 * works, is not an object-level authorization failure.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class BolaOwnership {

    private final List<String> writeIdentities = new ArrayList<>();

    /** The identity of a request: its credential headers, or an empty string when it has none. */
    public static String identityOf(Map<String, String> headers) {
        Map<String, String> credentials = new TreeMap<>();
        if (headers != null) {
            headers.forEach(
                    (name, value) -> {
                        if (ScenarioAuthGuard.isCredentialHeader(name)) {
                            credentials.put(name.strip().toLowerCase(Locale.ROOT), value);
                        }
                    });
        }
        return credentials.toString().equals("{}") ? "" : credentials.toString();
    }

    /**
     * Why a response can never prove access to another user's object, or {@code null}: the step was
     * a login or registration, the status was not a success, or a write answered with no body (so
     * it shows neither which object it touched nor what changed).
     */
    public static String responseDenial(
            String method, int status, String body, boolean loginOrRegistration) {
        if (loginOrRegistration) {
            return "a login or registration step cannot show access to another user's object";
        }
        if (status < 200 || status >= 300) {
            return "the response status (" + status + ") is not a success";
        }
        boolean read = "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method);
        if (!read && (body == null || body.isBlank())) {
            return "a write that answers with an empty body shows neither the object it touched"
                    + " nor what changed";
        }
        return null;
    }

    /** Remembers the identity of a successful write that is neither a login nor a registration. */
    public void recordWrite(String identity) {
        writeIdentities.add(identity == null ? "" : identity);
    }

    /**
     * Why the finding is not proven, or {@code null} when it stands.
     *
     * @param confirmIdentity identity of the request that produced the confirmation
     */
    public String denial(String confirmIdentity) {
        String identity = confirmIdentity == null ? "" : confirmIdentity;
        if (writeIdentities.isEmpty()) {
            return "no earlier request of the scenario created or changed an object, so there is"
                    + " no owner the reader could differ from (registering or logging in does not"
                    + " count: user A must create or change the object with its own token before"
                    + " user B accesses it)";
        }
        boolean allAnonymous =
                identity.isEmpty() && writeIdentities.stream().allMatch(String::isEmpty);
        if (allAnonymous) {
            return null;
        }
        boolean differs = writeIdentities.stream().anyMatch(w -> !w.equals(identity));
        return differs
                ? null
                : "the confirming request used the same credential as the request that created the"
                        + " object, so it shows the owner's own access";
    }
}
