plugins {
    `java-library`
}

dependencies {
    api(project(":rootl-core"))
    implementation(project(":rootl-crypto"))
    implementation(project(":rootl-format"))
    implementation(project(":rootl-storage"))
    implementation(project(":rootl-integrity"))
}
