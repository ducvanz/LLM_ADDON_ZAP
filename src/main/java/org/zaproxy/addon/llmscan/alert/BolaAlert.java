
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
import org.zaproxy.addon.llmscan.parser.BolaModel;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Defines the add-on's dedicated Broken Object Level Authorization (BOLA) alert and raises it when
 * the existing confirmation logic ({@link
 * org.zaproxy.addon.llmscan.confirm.MatchReport#isConfirmed()}) confirms the vulnerability.
 *
 * <p>The alert is intentionally hardcoded to {@link Alert#RISK_HIGH} / {@link
 * Alert#CONFIDENCE_HIGH} because the underlying match criteria already proved, on a real HTTP
 * response, that an object owned by another authorization context was returned to the tester.
 */
public final class BolaAlert {

    private static final Logger LOGGER = LogManager.getLogger(BolaAlert.class);

    /** Plugin id used by this add-on for its own (non-scan-rule) alerts. */
    public static final int PLUGIN_ID = 60001;

    private static final String ALERT_REF = PLUGIN_ID + "-1";

    private BolaAlert() {}

    /**
     * Builds and raises the BOLA alert, attached to the given message/history reference, via {@link
     * ExtensionAlert}.
     *
     * @param message the HTTP message that confirmed the vulnerability
     * @param historyRef the history reference for that message (may be {@code null})
     * @param evidence short evidence snippet taken from the confirming response
     * @param otherInfo supporting details of the confirmation (sequence, request, matched fields)
     */
    public static void raise(
            HttpMessage message, HistoryReference historyRef, String evidence, String otherInfo) {
        raise(message, historyRef, evidence, otherInfo, "");
    }

    /** Raises the alert and appends the executed scenario to its description for ZAP reports. */
    public static void raise(
            HttpMessage message,
            HistoryReference historyRef,
            String evidence,
            String otherInfo,
            String scenarioDetails) {
        raise(message, historyRef, evidence, otherInfo, scenarioDetails, null);
    }

    /**
     * Raises the alert labelled by what the spec says about the object: a function-level failure
     * (no owner to compare with) is named as such instead of being reported as BOLA, and a finding
     * in an application without any login says so.
     */
    public static void raise(
            HttpMessage message,
            HistoryReference historyRef,
            String evidence,
            String otherInfo,
            String scenarioDetails,
            BolaModel.Classification classification) {
        ExtensionAlert extAlert =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            LOGGER.warn("BOLA alert not raised - ExtensionAlert is not available");
            return;
        }
        try {
            boolean function =
                    classification != null
                            && classification.kind() == BolaModel.Kind.FUNCTION_LEVEL;
            Alert.Builder builder =
                    baseBuilder()
                            .setMessage(message)
                            .setHistoryRef(historyRef)
                            .setEvidence(evidence)
                            .setOtherInfo(withClassification(otherInfo, classification))
                            .setDescription(withScenarioDetails(scenarioDetails, classification));
            if (function) {
                builder.setAlertRef(PLUGIN_ID + "-2")
                        .setName(Constant.messages.getString("llmscan.alert.bfla.name"))
                        .setSolution(Constant.messages.getString("llmscan.alert.bfla.solution"))
                        .setReference(Constant.messages.getString("llmscan.alert.bfla.reference"))
                        .setCweId(285)
                        .setTags(
                                CommonAlertTag.mergeTags(
                                        Map.of("llmscan:matching", "true"),
                                        CommonAlertTag.API_2023_API5_BROKEN_FUNCTION_LEVEL_AUTHZ,
                                        CommonAlertTag.OWASP_2021_A01_BROKEN_AC,
                                        CommonAlertTag.OWASP_2025_A01_BROKEN_AC));
            }
            Alert alert = builder.build();
            extAlert.alertFound(alert, null);
            LOGGER.warn(
                    "BOLA alert raised for {}",
                    historyRef != null
                            ? String.valueOf(historyRef.getURI())
                            : String.valueOf(message.getRequestHeader().getURI()));
        } catch (Exception e) {
            LOGGER.error("Failed to raise BOLA alert", e);
        }
    }

    private static String withScenarioDetails(
            String scenarioDetails, BolaModel.Classification classification) {
        boolean function =
                classification != null && classification.kind() == BolaModel.Kind.FUNCTION_LEVEL;
        String description =
                Constant.messages.getString(
                        function ? "llmscan.alert.bfla.desc" : "llmscan.alert.bola.desc");
        if (classification != null) {
            description +=
                    "\n\nClassification: "
                            + classification.kind().label()
                            + ". "
                            + classification.reason()
                            + ".";
        }
        return scenarioDetails == null || scenarioDetails.isBlank()
                ? description
                : description + "\n\nConfirmed scenario:\n" + scenarioDetails;
    }

    private static String withClassification(
            String otherInfo, BolaModel.Classification classification) {
        if (classification == null) {
            return otherInfo;
        }
        return "Classification: "
                + classification.kind().label()
                + " - "
                + classification.reason()
                + (otherInfo == null || otherInfo.isBlank() ? "" : "\n" + otherInfo);
    }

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
                .setName(Constant.messages.getString("llmscan.alert.bola.name"))
                .setRisk(Alert.RISK_HIGH)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setDescription(Constant.messages.getString("llmscan.alert.bola.desc"))
                .setSolution(Constant.messages.getString("llmscan.alert.bola.solution"))
                .setReference(Constant.messages.getString("llmscan.alert.bola.reference"))
                .setCweId(639)
                .setWascId(2)
                .setSource(Alert.Source.TOOL)
                .setTags(
                        CommonAlertTag.mergeTags(
                                Map.of("llmscan:matching", "true"),
                                CommonAlertTag.API_2023_API1_BROKEN_OBJECT_LEVEL_AUTHZ,
                                CommonAlertTag.OWASP_2021_A01_BROKEN_AC,
                                CommonAlertTag.OWASP_2025_A01_BROKEN_AC));
    }
}
