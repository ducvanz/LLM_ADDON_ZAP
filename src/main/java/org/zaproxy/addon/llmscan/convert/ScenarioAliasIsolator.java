package org.zaproxy.addon.llmscan.convert;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;


public final class ScenarioAliasIsolator {

    private ScenarioAliasIsolator() {}

    /**
     * Renames, in place, every alias in {@code sharedAliases} that a step of the sequence extracts.
     *
     * @param sequence the scenario to rewrite
     * @param sharedAliases aliases already present in the scenario's cache (the shared session)
     * @param suffix unique suffix for the new alias names, e.g. the scan's run id
     * @return old alias to new alias, empty when nothing was renamed
     */
    public static Map<String, String> isolate(
            RequestSequence sequence, Set<String> sharedAliases, String suffix) {
        Map<String, String> renamed = new LinkedHashMap<>();
        if (sequence == null || sharedAliases == null || sharedAliases.isEmpty()) {
            return renamed;
        }
        List<HttpRequestSpec> requests = sequence.getRequests();
        for (HttpRequestSpec spec : requests) {
            renamed.forEach((from, to) -> replacePlaceholder(spec, from, to));
            Map<String, String> extract = new LinkedHashMap<>();
            spec.getExtract()
                    .forEach(
                            (alias, path) -> {
                                if (sharedAliases.contains(alias)) {
                                    String isolated =
                                            renamed.computeIfAbsent(alias, a -> a + "_" + suffix);
                                    extract.put(isolated, path);
                                } else {
                                    extract.put(alias, path);
                                }
                            });
            spec.setExtract(extract);
        }
        return renamed;
    }

    private static void replacePlaceholder(HttpRequestSpec spec, String from, String to) {
        String token = "{{" + from + "}}";
        String replacement = "{{" + to + "}}";
        spec.setUrl(replace(spec.getUrl(), token, replacement));
        spec.setBody(replace(spec.getBody(), token, replacement));
        spec.setMatching(replace(spec.getMatching(), token, replacement));
        Map<String, String> headers = new LinkedHashMap<>();
        spec.getHeaders().forEach((k, v) -> headers.put(k, replace(v, token, replacement)));
        spec.setHeaders(headers);
    }

    private static String replace(String text, String token, String replacement) {
        return text == null ? null : text.replace(token, replacement);
    }
}
