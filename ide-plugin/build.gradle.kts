import org.jetbrains.intellij.platform.gradle.TestFrameworkType

plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.10"
    id("org.jetbrains.intellij.platform") version "2.20.1"
}

group = "dev.cocomellum"
version = providers.gradleProperty("pluginVersion").get()

kotlin {
    jvmToolchain(25)
    // Use the platform interfaces' JVM default methods instead of generating delegating overrides.
    compilerOptions { jvmDefault.set(org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode.NO_COMPATIBILITY) }
}

repositories {
    mavenCentral()
    intellijPlatform { defaultRepositories() }
}

dependencies {
    intellijPlatform {
        local(providers.gradleProperty("localIde"))
        testFramework(TestFrameworkType.Platform)
    }
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.opentest4j:opentest4j:1.3.0")
}

intellijPlatform {
    pluginConfiguration {
        ideaVersion { sinceBuild = "263" }
    }
    buildSearchableOptions = false
    instrumentCode = false
    // ./gradlew verifyPlugin checks the plugin against the same local IDE (internal/deprecated/missing APIs).
    pluginVerification {
        ides { local(file(providers.gradleProperty("localIde").get())) }
    }
}

// BridgeProcessTest runs the real ../gateway/ide_bridge.py: a change to the Python side must rerun the tests.
tasks.test {
    inputs.files(fileTree("../gateway") { include("**/*.py") }, file("../starter/detectors.py"))
        .withPropertyName("gatewayPython").withPathSensitivity(PathSensitivity.RELATIVE)
    // A fake key in the test JVM's environment, as an IDE started from a shell that sourced .env has a real one:
    // BridgeProcessStubTest checks that a key the bridge inherits is scrubbed. It also hides a real key from the tests.
    environment("MELLUM_KEY", "inherited-fake-key-1234")
}
