import org.zaproxy.gradle.addon.AddOnStatus

version = "0.0.1"
description = "Imports OpenAPI definitions using a fully custom LLM prompt and feeds the " +
    "generated HTTP request sequences into ZAP for scanning. Fully isolated: ships its own "

zapAddOn {
    addOnName.set("LLM OpenAPI Scan Importer")
    addOnStatus.set(AddOnStatus.ALPHA)
    zapVersion.set("2.17.0")

    manifest {
        author.set("DucVan")
        dependencies {
            addOns {
                register("commonlib") {
                    version.set(">=1.30.0")
                }
                register("reports") {
                    version.set(">=0.0.0")
                }
            }
        }
    }
}

dependencies {
    zapAddOn("commonlib")
    zapAddOn("reports")

    // Only dependency beyond the JDK's own java.net.http client: JSON handling.
    implementation("com.fasterxml.jackson.core:jackson-databind:2.17.1")

    testImplementation(project(":testutils"))
    testImplementation("org.assertj:assertj-core:3.25.3")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
}
