plugins {
    `java-library`
}

dependencies {
    implementation(project(":rootl-core"))
    implementation(project(":rootl-crypto"))
    implementation(project(":rootl-format"))
    implementation(project(":rootl-storage"))
    implementation(project(":rootl-integrity"))
    implementation(project(":rootl-application"))
    implementation(libs.jmh.core)
    annotationProcessor(libs.jmh.annprocess)
}

tasks.register<JavaExec>("runJmh") {
    group = "verification"
    description = "Runs RootL Ark JMH benchmarks"
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("org.openjdk.jmh.Main")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    val customArgs = providers.gradleProperty("jmhArgs").orNull
    if (customArgs != null && customArgs.isNotBlank()) {
        args(customArgs.trim().split(Regex("\\s+")))
    } else {
        args("-wi", "1", "-i", "3", "-f", "1", "-bm", "avgt", "-tu", "ms")
    }
}
