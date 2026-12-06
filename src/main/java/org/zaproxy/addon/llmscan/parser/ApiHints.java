package org.zaproxy.addon.llmscan.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Derives deterministic, dataset-independent hints from the extracted API list so the LLM does not
 * have to guess them. Many specs (e.g. Toggle API) document neither the login response nor the id
 * returned by a create call, which made generated scenarios stall at the first 401/unresolved id.
 */
public final class ApiHints {

    private static final Pattern AUTH_PATH =
            Pattern.compile("(?i)/(auth|authenticate|login|signin|sign-in|token|session)s?(/|$)");

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private ApiHints() {}

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    /** Returns hint text to append to a prompt, or an empty string when nothing applies. */
    public static String build(String extractedApisJson) {
        return build(extractedApisJson, false);
    }

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    /**
     * Same as {@link #build(String)}; with {@code documentedTokenField} the login hint tells the
     * model to take the token field name from the documented/observed login response instead of
     * guessing it.
     */
    public static String build(String extractedApisJson, boolean documentedTokenField) {
        JsonNode apis;
        try {
            apis = new ObjectMapper().readTree(extractedApisJson);
        } catch (Exception e) {
            return "";
        }
        if (apis == null || !apis.isArray()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        String authLine = authHint(apis, documentedTokenField);
        if (authLine != null) {
            sb.append(authLine);
        }
        boolean needsToken = false;
        List<String> emptyCreates = new ArrayList<>();
        for (JsonNode api : apis) {
            if (api.has("auth") && api.get("auth").size() > 0) {
                needsToken = true;
            }
            if ("POST".equals(api.path("method").asText())
                    && api.has("requestBody")
                    && !api.has("responseBody")
                    && !AUTH_PATH.matcher(api.path("path").asText()).find()) {
                emptyCreates.add(api.path("path").asText());
            }
        }
        if (needsToken && authLine == null) {
            sb.append(
                    "\nAUTH HINT: endpoints require authentication but no login endpoint was"
                            + " detected; look for a documented auth flow before using them.");
        }
        if (documentedTokenField) {
            sb.append(BolaModel.from(extractedApisJson).describeOwnership());
        }
        if (!emptyCreates.isEmpty() && !documentedTokenField) {
            sb.append(
                    "\nCREATE HINT: these POST endpoints document no response body, so they may"
                            + " return an empty body and no id: "
                            + String.join(
                                    ", ", emptyCreates.subList(0, Math.min(6, emptyCreates.size())))
                            + ". After creating, read the id from the matching list endpoint"
                            + " (GET on the collection path) with an extract path such as"
                            + " \"[-1].id\" (last element) or \"[0].id\" (first element), or search"
                            + " by the unique name you used. The engine reads field names"
                            + " case-insensitively and also accepts a plain-text token body.");
        }
        if (!emptyCreates.isEmpty() && documentedTokenField) {
            sb.append(
                    "\nCREATE HINT: these POST endpoints document no response body, so the id may not"
                            + " come back: "
                            + String.join(
                                    ", ", emptyCreates.subList(0, Math.min(6, emptyCreates.size())))
                            + ". Look at the live observation of the create first; if it shows the id,"
                            + " extract it from that response. Only otherwise read the collection GET"
                            + " and take the element that carries the unique name you sent (the last"
                            + " element is not reliable when the collection is nested or sorted).");
        }
        return sb.toString();
    }

    // Chức năng: Tạo gợi ý nhận diện thông tin xác thực từ operation.
    private static String authHint(JsonNode apis, boolean documentedTokenField) {
        for (JsonNode api : apis) {
            String path = api.path("path").asText();
            if ("POST".equals(api.path("method").asText()) && AUTH_PATH.matcher(path).find()) {
                List<String> fields = new ArrayList<>();
                for (JsonNode f : api.path("requestBody").path("fields")) {
                    fields.add(f.path("path").asText());
                }
                return "\nAUTH HINT: login endpoint is POST "
                        + path
                        + (fields.isEmpty() ? "" : " with body fields " + fields)
                        + ". If a PRE-AUTHENTICATED SESSION is described below, use its {{auth_token}}"
                        + " and skip this. Otherwise register/create a test user first when a"
                        + " create-user endpoint exists, then call this endpoint with the same credentials, and store the token"
                        + (documentedTokenField
                                ? " with \"extract\": {\"user_token\": \"<token field>\"}, where <token field> is the"
                                        + " exact name in the login operation's documented responseBody (AUTH ENDPOINTS"
                                        + " memo) or in a live login observation; only when neither is known, try a"
                                        + " likely name (the engine matches names case-insensitively and accepts a"
                                        + " plain-text body). "
                                : " with e.g. \"extract\": {\"user_token\": \"token\"} (the response shape is"
                                        + " not documented; the engine matches the name case-insensitively and"
                                        + " accepts a plain-text body). ")
                        + "Send it as \"Authorization\": \"Bearer"
                        + " {{user_token}}\" on every endpoint that lists Bearer auth. A 401 on a"
                        + " protected endpoint means the token step is missing, not that the"
                        + " endpoint is broken.";
            }
        }
        return null;
    }
}
