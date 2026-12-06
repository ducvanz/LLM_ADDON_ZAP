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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

/** Bounded, unauthenticated GET-only reconnaissance used to learn live response schemas. */
public final class ApiDiscovery {
    private static final int MAX_PROBES = 5;
    private static final ObjectMapper JSON = new ObjectMapper();

    private ApiDiscovery() {}

    public static List<String> probe(String apiJson, String targetUrl) {
        List<String> notes = new ArrayList<>();
        try {
            JsonNode apis = JSON.readTree(apiJson);
            HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            int sent = 0;
            for (JsonNode api : apis) {
                if (sent >= MAX_PROBES) break;
                String method = api.path("method").asText("");
                String path = api.path("path").asText("");
                if (!"GET".equalsIgnoreCase(method)
                        || (api.path("auth").isArray() && api.path("auth").size() > 0)
                        || !safePath(path)) continue;
                String base = targetUrl.replaceAll("/+$", "");
                String url = base + "/" + path.replaceFirst("^/+", "");
                try {
                    HttpRequestSpec spec = new HttpRequestSpec();
                    spec.setMethod("GET");
                    spec.setUrl(url);
                    spec.getHeaders().put("Accept", "application/json");
                    HttpMessage message = HttpMessageFactory.toHttpMessage(spec);
                    RequestPacer.awaitPermit();
                    sender.sendAndReceive(message, false);
                    int status = message.getResponseHeader().getStatusCode();
                    String shape = shape(message.getResponseBody().toString());
                    notes.add("GET " + path + " => status=" + status + ", response=" + shape);
                    sent++;
                } catch (Exception e) {
                    notes.add(
                            "GET "
                                    + path
                                    + " => probe failed ("
                                    + e.getClass().getSimpleName()
                                    + ")");
                    sent++;
                }
            }
        } catch (Exception e) {
            notes.add("Discovery skipped: could not read extracted API list.");
        }
        if (notes.isEmpty())
            notes.add("No safe unauthenticated GET endpoints qualified for discovery.");
        return notes;
    }

    private static boolean safePath(String path) {
        if (path.isBlank() || path.contains("{") || path.contains("?") || path.contains("#"))
            return false;
        String lower = path.toLowerCase(Locale.ROOT);
        for (String risky :
                List.of(
                        "createdb",
                        "create-db",
                        "delete",
                        "reset",
                        "seed",
                        "init",
                        "toggle",
                        "execute",
                        "import",
                        "export",
                        "logout",
                        "shutdown",
                        "migrate")) if (lower.contains(risky)) return false;
        return true;
    }

    /** Reports only JSON paths and types; never forwards response values into an LLM prompt. */
    private static String shape(String body) {
        try {
            JsonNode root = JSON.readTree(body);
            List<String> fields = new ArrayList<>();
            collect(root, "$", fields);
            return fields.isEmpty()
                    ? root.getNodeType().name().toLowerCase(Locale.ROOT)
                    : String.join(", ", fields);
<<<<<<< HEAD
        } catch (Exception | LinkageError ignored) {
=======
<<<<<<< HEAD
        } catch (Exception | LinkageError ignored) {
=======
        } catch (Exception ignored) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return "non-JSON response";
        }
    }

    private static void collect(JsonNode node, String path, List<String> fields) {
        if (fields.size() >= 35 || node == null) return;
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext() && fields.size() < 35) {
                String name = names.next();
                JsonNode child = node.get(name);
                String childPath = path + "." + name;
                fields.add(childPath + ":" + child.getNodeType().name().toLowerCase(Locale.ROOT));
                if (child.isContainerNode()) collect(child, childPath, fields);
            }
        } else if (node.isArray() && node.size() > 0) collect(node.get(0), path + "[]", fields);
    }
}
