plugins {
    `java-library`
}

dependencies {
    testImplementation(project(":rootl-core"))
    testImplementation(project(":rootl-crypto"))
    testImplementation(project(":rootl-format"))
    testImplementation(project(":rootl-storage"))
    testImplementation(project(":rootl-integrity"))
    testImplementation(project(":rootl-application"))
    testImplementation(project(":rootl-cli"))
    testImplementation(libs.picocli)
}
