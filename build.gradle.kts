import org.gradle.api.publish.PublishingExtension

plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.android.kmp.library) apply false
}

val kitVersion = providers.gradleProperty("version")
    .orElse(providers.environmentVariable("KIT_VERSION"))
    .orElse("0.1.0")
    .get()
    .removePrefix("v")

subprojects {
    group = "dev.kira.security"
    version = kitVersion

    plugins.withId("maven-publish") {
        extensions.configure<PublishingExtension> {
            repositories {
                maven {
                    name = "GitHubPackages"
                    url = uri("https://maven.pkg.github.com/kira-bots/kira-security-kit")
                    credentials {
                        username = System.getenv("GITHUB_ACTOR") ?: findProperty("gpr.user")?.toString().orEmpty()
                        password = System.getenv("GITHUB_TOKEN") ?: findProperty("gpr.key")?.toString().orEmpty()
                    }
                }
            }
        }
    }
}
