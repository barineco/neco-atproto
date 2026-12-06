plugins {
    java
    `maven-publish`
}

group = "io.github.barineco"
version = "0.3.0"

repositories { mavenCentral() }
dependencies {
    implementation("com.fasterxml.jackson.core:jackson-databind:2.18.2")
    implementation("io.github.barineco:necoherence:0.4.0")
    implementation("io.github.barineco:necoherence-http-adapter:0.4.0")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

tasks.test {
    failOnNoDiscoveredTests = false
}

tasks.register("printSmokeClasspath") {
    val classpath = sourceSets.test.get().runtimeClasspath
    dependsOn(classpath)
    doLast { println(classpath.asPath) }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            artifactId = "neco-atproto-java"
            pom {
                name.set("neco-atproto-java")
                description.set("AT Protocol Lexicon types, codecs, DRISL/CAR, permission sets, and goal catalog for Java")
                url.set("https://github.com/barineco/neco-atproto")
                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("barineco")
                        name.set("barineco")
                    }
                }
                scm {
                    url.set("https://github.com/barineco/neco-atproto")
                    connection.set("scm:git:https://github.com/barineco/neco-atproto.git")
                    developerConnection.set("scm:git:ssh://git@github.com/barineco/neco-atproto.git")
                }
            }
        }
    }
}
