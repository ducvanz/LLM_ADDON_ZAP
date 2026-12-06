import org.zaproxy.gradle.addon.AddOnStatus

version = "0.0.1"
description = "Imports OpenAPI definitions using a fully custom LLM prompt and feeds the " +
    "generated HTTP request sequences into ZAP for scanning. Fully isolated: ships its own "

zapAddOn {
    addOnName.set("LLM OpenAPI Scan Importer")
    addOnStatus.set(AddOnStatus.ALPHA)
    zapVersion.set("2.17.0")

    manifest {
        author.set("hehe")
        // url.set("https://github.com/yourname/zap-llmscan-addon")

        // Deliberately NOT depending on the "llm" add-on. This keeps provider choice,
        // prompt handling, parsing and failure modes fully isolated in this project so
        // it can be developed, tested and released independently.
        dependencies {
            addOns {
                register("commonlib") {
                    version.set(">=1.30.0")
                }
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
<<<<<<< HEAD
                register("reports") {
                    version.set(">=0.0.0")
                }
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            }
        }
    }
}

dependencies {
    zapAddOn("commonlib")
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
<<<<<<< HEAD
    zapAddOn("reports")
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    // Only dependency beyond the JDK's own java.net.http client: JSON handling.
    implementation("com.fasterxml.jackson.core:jackson-databind:2.17.1")

    testImplementation(project(":testutils"))
    testImplementation("org.assertj:assertj-core:3.25.3")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
}
