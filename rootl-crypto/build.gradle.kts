plugins {
    `java-library`
}

dependencies {
    api(project(":rootl-core"))
    implementation(libs.bouncycastle.prov)
}
