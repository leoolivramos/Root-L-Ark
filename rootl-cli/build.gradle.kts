plugins {
    application
}

dependencies {
    implementation(project(":rootl-application"))
    implementation(libs.picocli)
}

application {
    applicationName = "rootl"
    mainClass.set("io.rootl.cli.RootlArkCli")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}
