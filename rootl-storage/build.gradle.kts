plugins {
    `java-library`
}

dependencies {
    api(project(":rootl-core"))
    implementation(project(":rootl-format"))
    implementation(libs.zstd.jni)
}
