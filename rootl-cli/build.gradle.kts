plugins {
    application
}

dependencies {
    implementation(project(":rootl-application"))
    implementation(libs.picocli)
}

application {
    mainClass.set("io.rootl.cli.RootlArkCli")
}
