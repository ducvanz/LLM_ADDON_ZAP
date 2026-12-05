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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Feeds the parsed, validated requests into ZAP so they show up in History / Sites Tree and become
 * available to Active Scan, the Requester, Fuzzer, etc - exactly like manually browsed traffic
 * would.
 *
 * <p>Every request is sent via {@link HttpSender} to actually transmit it to the target server and
 * receive a response, then added to History / Sites Tree. Every request is tagged with its sequence
 * name so consecutive/related requests stay identifiable and groupable after import.
 */
public final class HistoryImporter {

    private static final Logger LOGGER = LogManager.getLogger(HistoryImporter.class);

    private HistoryImporter() {}

    /**
     * Imports a request sequence by actually sending each request to the target server, then adding
     * the request+response to ZAP History and Sites Tree.
     *
     * @param sequence the sequence of requests to import
     * @return the number of requests successfully imported
     */
    public static int importSequence(RequestSequence sequence) {
        int imported = 0;
        Session session = Model.getSingleton().getSession();
        ExtensionHistory extHistory =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionHistory.class);

        HttpSender sender = null;
        try {
            sender =
                    new HttpSender(
                            Model.getSingleton().getOptionsParam().getConnectionParam(),
                            true,
                            HttpSender.MANUAL_REQUEST_INITIATOR);
        } catch (Exception e) {
            LOGGER.warn("Could not create HttpSender, requests will be added without response", e);
            output(
                    "[llmscan] Warning: Could not create HttpSender - requests will have no response");
        }

        for (HttpRequestSpec spec : sequence.getRequests()) {
            try {
                HttpMessage msg = HttpMessageFactory.toHttpMessage(spec);

                if (sender != null) {
                    try {
                        sender.sendAndReceive(msg, false);
                    } catch (Exception e) {
                        LOGGER.warn(
                                "Failed to send {} {}: {}",
                                spec.getMethod(),
                                spec.getUrl(),
                                e.getMessage());
                        output(
                                "[llmscan] Send FAILED: "
                                        + spec.getMethod()
                                        + " "
                                        + spec.getUrl()
                                        + " - "
                                        + e.getMessage());
                    }
                }

                HistoryReference ref =
                        new HistoryReference(session, HistoryReference.TYPE_ZAP_USER, msg);

                if (sequence.getName() != null) {
                    ref.addTag("llmscan:" + sequence.getName());
                }

                if (extHistory != null) {
                    extHistory.addHistory(ref);
                }
                session.getSiteTree().addPath(ref, msg);

                imported++;
            } catch (HttpMalformedHeaderException | DatabaseException e) {
                LOGGER.warn("Skipping request that ZAP could not accept: {}", spec, e);
                output("[llmscan] Skipped (malformed): " + spec);
            }
        }
        return imported;
    }

    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
            }
        } catch (Exception e) {
            LOGGER.debug("Could not write to Output panel: {}", e.getMessage());
        }
    }
}
