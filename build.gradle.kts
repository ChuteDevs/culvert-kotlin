import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.10"
    `maven-publish`
}

group = "life.chute"
version = "0.1.0"

repositories {
    mavenCentral()
}

// The one Android class that Culvert calls, so that it can be compiled without an SDK.
val stubs: SourceSet by sourceSets.creating

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    compileOnly(stubs.output)
    testImplementation(kotlin("test"))
    testImplementation("net.java.dev.jna:jna:5.14.0")
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget = JvmTarget.JVM_1_8
        freeCompilerArgs.add("-Xjdk-release=1.8")
        allWarningsAsErrors = true
    }
}

java {
    withSourcesJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 8
    options.compilerArgs.add("-Xlint:-options")
}

tasks.test {
    useJUnitPlatform()
    // The path of a boringtun library. See interop/run.sh.
    providers.gradleProperty("boringtun").orNull?.let { systemProperty("boringtun", it) }
}

publishing {
    publications.create<MavenPublication>("maven") {
        artifactId = "culvert"
        from(components["java"])
        pom {
            name = "Culvert"
            description = "The WireGuard protocol in Kotlin, for the JVM and Android"
            url = "https://github.com/ChuteDevs/culvert-kotlin"
            licenses {
                license {
                    name = "BSD-3-Clause"
                    url = "https://opensource.org/license/bsd-3-clause"
                }
            }
            developers {
                developer {
                    name = "ChuteDevs"
                    url = "https://github.com/ChuteDevs"
                }
            }
            scm {
                url = "https://github.com/ChuteDevs/culvert-kotlin"
                connection = "scm:git:https://github.com/ChuteDevs/culvert-kotlin.git"
            }
        }
    }
}
