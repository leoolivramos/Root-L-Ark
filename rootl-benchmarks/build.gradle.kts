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
