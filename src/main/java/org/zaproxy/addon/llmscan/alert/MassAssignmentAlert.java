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
package org.zaproxy.addon.llmscan.alert;

import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Defines the add-on's dedicated Mass Assignment alert and raises it when the existing confirmation
 * logic ({@link org.zaproxy.addon.llmscan.confirm.MatchReport#isConfirmed()}) confirms the
 * vulnerability.
 *
 * <p>The alert is intentionally hardcoded to {@link Alert#RISK_HIGH} / {@link
 * Alert#CONFIDENCE_HIGH} because the underlying match criteria already proved, on a real HTTP
 * response, that the injected field was accepted and persisted by the target API.
 */
public final class MassAssignmentAlert {

    private static final Logger LOGGER = LogManager.getLogger(MassAssignmentAlert.class);

    /** Plugin id used by this add-on for its own (non-scan-rule) alerts. */
    public static final int PLUGIN_ID = 60000;

<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
<<<<<<< HEAD
    private static final String ALERT_REF = PLUGIN_ID + "-1";
=======
    private static final String ALERT_REF = "llmscan-1";
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    private MassAssignmentAlert() {}

    /**
     * Builds and raises the Mass Assignment alert, attached to the given message/history reference,
     * via {@link ExtensionAlert}.
     *
     * @param message the HTTP message that confirmed the vulnerability
     * @param historyRef the history reference for that message (may be {@code null})
     * @param evidence short evidence snippet taken from the confirming response
     * @param otherInfo supporting details of the confirmation (sequence, request, matched fields)
     */
    public static void raise(
            HttpMessage message, HistoryReference historyRef, String evidence, String otherInfo) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        raise(message, historyRef, evidence, otherInfo, "");
    }

    /** Raises the alert and appends the executed scenario to its description for ZAP reports. */
    public static void raise(
            HttpMessage message,
            HistoryReference historyRef,
            String evidence,
            String otherInfo,
            String scenarioDetails) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        ExtensionAlert extAlert =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            LOGGER.warn("Mass Assignment alert not raised - ExtensionAlert is not available");
            return;
        }
        try {
            Alert alert =
                    baseBuilder()
                            .setMessage(message)
                            .setHistoryRef(historyRef)
                            .setEvidence(evidence)
                            .setOtherInfo(otherInfo)
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
<<<<<<< HEAD
                            .setDescription(withScenarioDetails(scenarioDetails))
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            .build();
            extAlert.alertFound(alert, null);
            LOGGER.warn(
                    "Mass Assignment alert raised for {}",
                    historyRef != null
                            ? String.valueOf(historyRef.getURI())
                            : String.valueOf(message.getRequestHeader().getURI()));
        } catch (Exception e) {
            LOGGER.error("Failed to raise Mass Assignment alert", e);
        }
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static String withScenarioDetails(String scenarioDetails) {
        String description = Constant.messages.getString("llmscan.alert.massassignment.desc");
        return scenarioDetails == null || scenarioDetails.isBlank()
                ? description
                : description + "\n\nConfirmed scenario:\n" + scenarioDetails;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Returns an example alert (no message/history reference attached) used to describe the alert
     * in documentation and tests.
     *
     * @return the example alert
     */
    public static Alert getExampleAlert() {
        return baseBuilder().build();
    }

    private static Alert.Builder baseBuilder() {
        return Alert.builder()
                .setPluginId(PLUGIN_ID)
                .setAlertRef(ALERT_REF)
                .setName(Constant.messages.getString("llmscan.alert.massassignment.name"))
                .setRisk(Alert.RISK_HIGH)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setDescription(Constant.messages.getString("llmscan.alert.massassignment.desc"))
                .setSolution(Constant.messages.getString("llmscan.alert.massassignment.solution"))
                .setReference(Constant.messages.getString("llmscan.alert.massassignment.reference"))
                .setCweId(915)
                .setWascId(20)
                .setSource(Alert.Source.TOOL)
                .setTags(
                        CommonAlertTag.mergeTags(
                                Map.of(
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
<<<<<<< HEAD
                                        "llmscan:matching",
                                        "true",
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                                        "API_2019_API6",
                                        "https://owasp.org/www-project-api-security/"),
                                CommonAlertTag.API_2023_API3_BROKEN_OBJECT_PROPERTY_LEVEL_AUTHZ,
                                CommonAlertTag.OWASP_2021_A01_BROKEN_AC,
                                CommonAlertTag.OWASP_2025_A01_BROKEN_AC));
    }
}
