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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * What the spec says about who owns an object, used to tell an object-level failure (BOLA) from a
 * function-level one (BFLA) and from a plain lack of authentication, instead of assuming that every
 * resource belongs to a user. A resource belongs to a user only when it is the user/account object
 * itself or when its schema has a field that links it to a user (an owner or user id). A field such
 * as a book's list of current renters is not ownership.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class BolaModel {

    /** How a confirmed access to an object is to be labelled. */
    public enum Kind {
        /** The application has identities and the object belongs to one of them. */
        OBJECT_LEVEL("Broken Object Level Authorization"),
        /**
         * The object has no owner in the spec: the operation itself should have been restricted.
         */
        FUNCTION_LEVEL("Broken Function Level Authorization"),
        /** The object belongs to a user but the application has no way to tell users apart. */
        NO_IDENTITY("Broken Object Level Authorization (no identity control)"),
        /** A read that is not access to a user's object: a public catalogue or a list. */
        UNOWNED_READ("Public read of an object without an owner");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        // Chức năng: Xác định mức ưu tiên hoặc nhãn phân loại.
        public String label() {
            return label;
        }
    }

    // Chức năng: Xử lý bước Classification trong lớp BolaModel.
    /** A label and the reason for it, for alert text and logs. */
    public record Classification(Kind kind, String reason) {}

    /** One collection with item endpoints, e.g. {@code /users} and {@code /users/{id}}. */
    public static final class Resource {
        private final String collection;
        private final String itemPath;
        private JsonNode createApi;
        private final Map<String, JsonNode> itemApis = new LinkedHashMap<>();
        private final Set<String> fields = new LinkedHashSet<>();

        Resource(String collection, String itemPath) {
            this.collection = collection;
            this.itemPath = itemPath;
        }

        // Chức năng: Chuẩn bị hoặc xử lý dữ liệu cho bước sau.
        public String collection() {
            return collection;
        }

        // Chức năng: Trả về path của resource trong mô hình BOLA.
        public String itemPath() {
            return itemPath;
        }

        // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
        /** The POST on the collection, or {@code null}. */
        public JsonNode createApi() {
            return createApi;
        }

        // Chức năng: Trả về operation API gắn với resource trong mô hình BOLA.
        /** The operation of the given method on the item path, or {@code null}. */
        public JsonNode itemApi(String method) {
            return itemApis.get(method);
        }

        // Chức năng: Trả về các field được phân loại trong mô hình.
        /** Lower-case field names known from the request and response schemas. */
        public Set<String> fields() {
            return fields;
        }

        // Chức năng: Kiểm tra trạng thái UserObject.
        /** The resource is the account itself (users, accounts, members...). */
        public boolean isUserObject() {
            for (String segment : collection.split("/")) {
                if (USER_COLLECTION.matcher(segment).matches()) {
                    return true; // also /users/v1, /api/accounts
                }
            }
            return fields.contains("username") || fields.contains("email");
        }

        // Chức năng: Kiểm tra sự tồn tại OwnerField.
        /** A field links the object to a user. */
        public boolean hasOwnerField() {
            return fields.stream().anyMatch(f -> OWNER_FIELD.matcher(f).matches());
        }

        // Chức năng: Kiểm tra trạng thái Owned.
        /** The object belongs to a user. */
        public boolean isOwned() {
            return isUserObject() || hasOwnerField();
        }

        // Chức năng: Kiểm tra hành vi ownershipKnown theo trường hợp được đặt tên.
        /** Whether the spec says enough about the object to claim it has no owner. */
        public boolean ownershipKnown() {
            return isOwned() || !fields.isEmpty();
        }

        // Chức năng: Trả về field được xem là ID của resource.
        /** The name of the identifier field in a create response (usually {@code id}). */
        public String idField() {
            for (String candidate : List.of("id", "_id", "uuid")) {
                if (fieldsOf(createApi, "responseBody").contains(candidate)) {
                    return candidate;
                }
            }
            for (String f : fieldsOf(createApi, "responseBody")) {
                if (f.endsWith("id")) {
                    return f;
                }
            }
            return "id";
        }
    }

    private static final Pattern USER_COLLECTION =
            Pattern.compile(
                    "(?i)(users?|accounts?|members?|profiles?|customers?|people|employees)");

    private static final Pattern OWNER_FIELD =
            Pattern.compile(
                    "(owner|ownerid|owner_id|ownername|owner_name|userid|user_id|createdby|created_by"
                            + "|accountid|account_id|customerid|customer_id|memberid|member_id)");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final boolean identity;
    private final List<Resource> resources = new ArrayList<>();

    /** "METHOD /path/{param}" of every non-authentication operation addressed by an identifier. */
    private final List<String> objectOperations = new ArrayList<>();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private BolaModel(boolean identity) {
        this.identity = identity;
    }

    // Chức năng: Tạo đối tượng từ dữ liệu đầu vào.
    /** Builds the model from the extracted API list; an unparsable list gives an empty model. */
    public static BolaModel from(String extractedApisJson) {
        JsonNode apis;
        try {
            apis = MAPPER.readTree(extractedApisJson);
        } catch (Exception e) {
            return new BolaModel(false);
        }
        if (apis == null || !apis.isArray()) {
            return new BolaModel(false);
        }
        BolaModel model = new BolaModel(ProbePlanner.findLogin(apis) != null);
        Map<String, Resource> byItemPath = new LinkedHashMap<>();
        for (JsonNode api : apis) {
            String path = api.path("path").asText();
            int slash = path.lastIndexOf('/');
            if (slash <= 0
                    || !isPathParam(path.substring(slash + 1))
                    || ProbePlanner.isAuthPath(path)) {
                continue;
            }
            byItemPath.computeIfAbsent(
                    path, p -> new Resource(p.substring(0, p.lastIndexOf('/')), p));
        }
        for (JsonNode api : apis) {
            String path = api.path("path").asText();
            String method = api.path("method").asText().toUpperCase(Locale.ROOT);
            for (Resource r : byItemPath.values()) {
                if (path.equals(r.itemPath)) {
                    r.itemApis.put(method, api);
                    r.fields.addAll(fieldsOf(api, "requestBody"));
                    r.fields.addAll(fieldsOf(api, "responseBody"));
                } else if (path.equals(r.collection) && "POST".equals(method)) {
                    r.createApi = api;
                    r.fields.addAll(fieldsOf(api, "requestBody"));
                    r.fields.addAll(fieldsOf(api, "responseBody"));
                }
            }
        }
        model.resources.addAll(byItemPath.values());
        for (JsonNode api : apis) {
            String path = api.path("path").asText();
            if (path.contains("{") && !ProbePlanner.isAuthPath(path)) {
                model.objectOperations.add(
                        api.path("method").asText().toUpperCase(Locale.ROOT) + " " + path);
            }
        }
        return model;
    }

    // Chức năng: Kiểm tra sự tồn tại Identity.
    /** The application can tell users apart (the spec has a login operation). */
    public boolean hasIdentity() {
        return identity;
    }

    // Chức năng: Trả về danh sách resource được nhận diện.
    public List<Resource> resources() {
        return resources;
    }

    // Chức năng: Phân loại operation hoặc field theo quy tắc BOLA.
    /**
     * Labels a request to an object, or returns the object-level default for a URL that matches no
     * resource of the spec.
     */
    public Classification classify(String method, String url) {
        Resource resource = resourceOf(url);
        boolean read = "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method);
        if (resource == null && read) {
            String path = pathOf(url);
            for (Resource r : resources) {
                if (r.collection.equals(path)) {
                    return new Classification(
                            Kind.UNOWNED_READ,
                            path
                                    + " lists a collection, it is not access to one object by its"
                                    + " identifier");
                }
            }
        }
        if (resource == null) {
            return identity
                    ? new Classification(Kind.OBJECT_LEVEL, "no ownership information in the spec")
                    : new Classification(Kind.NO_IDENTITY, "the application has no login");
        }
        if (resource.isOwned()) {
            return identity
                    ? new Classification(
                            Kind.OBJECT_LEVEL,
                            resource.collection
                                    + " objects belong to a user ("
                                    + ownerEvidence(resource)
                                    + ")")
                    : new Classification(
                            Kind.NO_IDENTITY,
                            resource.collection
                                    + " objects belong to a user ("
                                    + ownerEvidence(resource)
                                    + ") but the spec has no login, so callers cannot be told apart:"
                                    + " this is missing authentication on a user's object");
        }
        if (!resource.ownershipKnown()) {
            return identity
                    ? new Classification(Kind.OBJECT_LEVEL, "no schema to tell who owns the object")
                    : new Classification(Kind.NO_IDENTITY, "the application has no login");
        }
        return read
                ? new Classification(
                        Kind.UNOWNED_READ,
                        resource.collection
                                + " objects have no owner field (fields "
                                + resource.fields
                                + "): reading them is a public catalogue")
                : new Classification(
                        Kind.FUNCTION_LEVEL,
                        resource.collection
                                + " objects have no owner field (fields "
                                + resource.fields
                                + "), so changing or deleting them is a function-level"
                                + " restriction, not an ownership check"
                                + (identity ? "" : " (the application also has no login)"));
    }

    // Chức năng: Xử lý bước operationOf trong lớp BolaModel.
    /**
     * The spec operation ("METHOD /path/{param}") that a request addresses, or {@code null} when it
     * addresses no object by identifier.
     */
    public String operationOf(String method, String url) {
        String path = pathOf(url);
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        String best = null;
        for (String op : objectOperations) {
            String template = op.substring(op.indexOf(' ') + 1);
            if (op.startsWith(m + " ")
                    && matches(template, path)
                    && (best == null || op.length() > best.length())) {
                best = op;
            }
        }
        return best;
    }

    // Chức năng: Xử lý bước untestedObjectOperations trong lớp BolaModel.
    /**
     * Object operations that can show an object-level failure (not a public read or a
     * function-level change) and that no scenario has verified yet, for the memo: steers the next
     * round to resources it has not tried instead of repeating the same one.
     */
    public List<String> untestedObjectOperations(java.util.Collection<String> tested) {
        List<String> out = new ArrayList<>();
        for (String op : objectOperations) {
            String method = op.substring(0, op.indexOf(' '));
            String path = op.substring(op.indexOf(' ') + 1);
            Kind kind = classify(method, path).kind();
            if (kind != Kind.UNOWNED_READ && kind != Kind.FUNCTION_LEVEL && !tested.contains(op)) {
                out.add(op);
            }
        }
        return out;
    }

    // Chức năng: Xử lý bước rankedObjectOperations trong lớp BolaModel.
    /**
     * Object operations in the order worth testing first, from the spec alone: objects that carry
     * an owner field and can be created come first (a user's private object), then user accounts,
     * then the rest; reads before changes before deletes. Public reads and function-level changes
     * are left out.
     */
    public List<String> rankedObjectOperations() {
        List<String> ops = new ArrayList<>(untestedObjectOperations(List.of()));
        ops.sort(
                java.util.Comparator.comparingInt(this::resourceRank)
                        .thenComparingInt(BolaModel::methodRank));
        return ops;
    }

    // Chức năng: Xử lý bước resourceRank trong lớp BolaModel.
    private int resourceRank(String op) {
        String method = op.substring(0, op.indexOf(' '));
        Resource r = resourceOf(op.substring(op.indexOf(' ') + 1));
        if (r == null) {
            return 3;
        }
        if (r.hasOwnerField() && !r.isUserObject() && r.createApi() != null) {
            return 0;
        }
        if (r.isUserObject()) {
            return r.createApi() != null || "GET".equals(method) ? 1 : 2;
        }
        return 2;
    }

    // Chức năng: Xử lý bước methodRank trong lớp BolaModel.
    private static int methodRank(String op) {
        return switch (op.substring(0, op.indexOf(' '))) {
            case "GET" -> 0;
            case "PUT", "PATCH" -> 1;
            case "DELETE" -> 2;
            default -> 3;
        };
    }

    // Chức năng: Xử lý bước resourceOf trong lớp BolaModel.
    /** The resource whose item path matches the URL, longest template first. */
    public Resource resourceOf(String url) {
        String path = pathOf(url);
        Resource best = null;
        for (Resource r : resources) {
            if (matches(r.itemPath, path)
                    && (best == null || r.itemPath.length() > best.itemPath.length())) {
                best = r;
            }
        }
        return best;
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    /**
     * One line per resource for the LLM prompt, so it does not assume an owner that is not there.
     */
    public String describeOwnership() {
        if (resources.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder("\nOWNERSHIP FACTS (from the spec schemas):");
        for (Resource r : resources) {
            sb.append("\n- ").append(r.itemPath).append(": ");
            if (r.isUserObject()) {
                sb.append("the object IS a user account; another user's id reaches that account.");
            } else if (r.hasOwnerField()) {
                sb.append("belongs to the user named by its owner/user field.");
            } else if (r.ownershipKnown()) {
                sb.append(
                        "no field links it to a user (any user-like list on it is not ownership):"
                                + " do not claim an owner; reading it is a public catalogue, and a"
                                + " change or delete is function-level, not BOLA.");
            } else {
                sb.append("ownership unknown.");
            }
        }
        sb.append(
                identity
                        ? "\nThe spec has a login: create each user with its own credentials."
                        : "\nThe spec has NO login: there are no user contexts. Do not invent"
                                + " users, tokens or X-User headers; send requests without"
                                + " credentials and report it as missing authentication.");
        return sb.toString();
    }

    // Chức năng: Kiểm tra hành vi ownerEvidence theo trường hợp được đặt tên.
    private static String ownerEvidence(Resource r) {
        return r.isUserObject()
                ? "it is the user account"
                : "owner field "
                        + r.fields.stream()
                                .filter(f -> OWNER_FIELD.matcher(f).matches())
                                .findFirst()
                                .orElse("?");
    }

    // Chức năng: Xử lý bước fieldsOf trong lớp BolaModel.
    /** Lower-case field names (last path segment) of the request body or of the 2xx responses. */
    static Set<String> fieldsOf(JsonNode api, String section) {
        Set<String> out = new LinkedHashSet<>();
        if (api == null) {
            return out;
        }
        JsonNode node = api.path(section);
        List<JsonNode> lists = new ArrayList<>();
        if (node.isArray()) {
            for (JsonNode response : node) {
                if (response.path("status").asText("200").startsWith("2")) {
                    lists.add(response.path("fields"));
                }
            }
        } else {
            lists.add(node.path("fields"));
        }
        for (JsonNode fields : lists) {
            for (JsonNode f : fields) {
                // "[].owner" (array of objects) and "meta.owner" (nested) both name the field
                // "owner"; a wider net only ever finds more owners, which keeps findings.
                String name = f.path("path").asText().replace("[]", "");
                name = name.substring(name.lastIndexOf('.') + 1);
                if (!name.isEmpty()) {
                    out.add(name.toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    // Chức năng: Kiểm tra trạng thái PathParam.
    private static boolean isPathParam(String segment) {
        return segment.startsWith("{") && segment.endsWith("}");
    }

    // Chức năng: Xử lý bước pathOf trong lớp BolaModel.
    private static String pathOf(String url) {
        String path = url == null ? "" : url;
        int scheme = path.indexOf("://");
        if (scheme >= 0) {
            int slash = path.indexOf('/', scheme + 3);
            path = slash < 0 ? "/" : path.substring(slash);
        }
        int cut = path.indexOf('?');
        if (cut >= 0) {
            path = path.substring(0, cut);
        }
        return path.length() > 1 && path.endsWith("/")
                ? path.substring(0, path.length() - 1)
                : path;
    }

    // Chức năng: Kiểm tra dữ liệu hoặc bằng chứng theo quy tắc.
    private static boolean matches(String template, String path) {
        String[] t = template.split("/");
        String[] p = path.split("/");
        if (t.length != p.length) {
            return false;
        }
        for (int i = 0; i < t.length; i++) {
            boolean param = isPathParam(t[i]);
            if (param ? p[i].isEmpty() : !t[i].equals(p[i])) {
                return false;
            }
        }
        return true;
    }
}
