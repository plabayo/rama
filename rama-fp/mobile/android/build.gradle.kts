import groovy.json.JsonSlurper

plugins {
    id("com.android.application") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.20"
}

val sdk = providers.gradleProperty("compileApi").get().toInt()

val identities = JsonSlurper().parse(file("../../../rama-cli/src/cmd/serve/fp/identities.json")) as Map<*, *>
val probe = identities[providers.environmentVariable("RAMA_PROBE").getOrElse("primary")] as Map<*, *>

android {
    namespace = "org.ramaproxy.fp"
    compileSdk = sdk
    buildToolsVersion = providers.gradleProperty("buildTools").get()

    defaultConfig {
        minSdk = 26
        targetSdk = sdk
        applicationId = probe["package"] as String
        versionCode = (probe["version_code"] as Number).toInt()
        versionName = probe["version"] as String
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].assets.srcDir("../assets")
}

// Standalone builds use the defaults. The matrix supplies exact releases.
dependencies {
    implementation("com.squareup.okhttp3:okhttp:${providers.gradleProperty("okhttpVersion").get()}")
    implementation("org.chromium.net:cronet-embedded:${providers.gradleProperty("cronetVersion").get()}")
}

kotlin.compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)

// An opt-in CI build trusts the throwaway test CA only on emulator loopback.
providers.gradleProperty("fixtureRes").orNull?.let { fixtureRes ->
    android.sourceSets["debug"].apply {
        manifest.srcFile("fixture/AndroidManifest.xml")
        res.srcDirs("fixture/res", fixtureRes)
    }
}
