import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.10"
    `maven-publish`
    signing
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

// The same sources always make the same files. They also do not contain the local time.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

// The licenses require this. The folder has its own name because Android apps fail to build
// when two libraries have the same file.
tasks.withType<Jar>().configureEach {
    from(files("LICENSE", "THIRD_PARTY_NOTICES.md")) {
        into("META-INF/life.chute.culvert")
    }
}

// Maven Central does not accept a library without this file. The documentation of the API
// is in the sources.
val javadocJar by tasks.registering(Jar::class) {
    archiveClassifier = "javadoc"
    from("README.md")
}

publishing {
    publications.create<MavenPublication>("maven") {
        artifactId = "culvert"
        from(components["java"])
        artifact(javadocJar)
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
                    email = "devs@chute.life"
                    url = "https://github.com/ChuteDevs"
                }
            }
            scm {
                url = "https://github.com/ChuteDevs/culvert-kotlin"
                connection = "scm:git:https://github.com/ChuteDevs/culvert-kotlin.git"
                developerConnection = "scm:git:ssh://git@github.com/ChuteDevs/culvert-kotlin.git"
            }
        }
    }
    repositories.maven {
        name = "staging"
        url = uri(layout.buildDirectory.dir("staging"))
    }
}

// Only for releases: whoever makes them passes -Psigning.gnupg.keyName.
val hasSigningKey = providers.gradleProperty("signing.gnupg.keyName").isPresent
if (hasSigningKey) {
    signing {
        useGpgCmd()
        sign(publishing.publications)
    }
}

val cleanStaging by tasks.registering(Delete::class) {
    delete(layout.buildDirectory.dir("staging"))
}

val publishToStaging = tasks.named("publishMavenPublicationToStagingRepository") {
    dependsOn(cleanStaging)
}

tasks.register<Zip>("centralBundle") {
    description = "Makes the file to upload to Maven Central."
    dependsOn(tasks.test, publishToStaging)
    from(layout.buildDirectory.dir("staging")) {
        exclude("**/maven-metadata.xml*")
    }
    archiveFileName = "culvert-$version-bundle.zip"
    destinationDirectory = layout.buildDirectory
    doFirst {
        require(hasSigningKey) { "signing.gnupg.keyName is not set, and Maven Central needs signatures" }
    }
}
