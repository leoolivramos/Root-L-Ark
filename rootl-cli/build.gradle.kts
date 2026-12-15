import org.gradle.api.tasks.Exec
import org.gradle.jvm.tasks.Jar

plugins {
    application
}

dependencies {
    implementation(project(":rootl-application"))
    implementation(project(":rootl-ui"))
    implementation(libs.picocli)
}

application {
    applicationName = "rootl"
    mainClass.set("io.rootl.cli.RootlArkCli")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

val uberJar = tasks.register<Jar>("uberJar") {
    group = "distribution"
    description = "Empacota a CLI RootL Ark e todas as dependências em um único JAR executável."
    archiveBaseName.set("rootl")
    archiveClassifier.set("all")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    manifest {
        attributes("Main-Class" to "io.rootl.cli.RootlArkCli")
    }
    from(sourceSets.main.get().output)
    dependsOn(configurations.runtimeClasspath)
    from({
        configurations.runtimeClasspath.get()
            .filter { it.name.endsWith(".jar") }
            .map { zipTree(it) }
    }) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/MANIFEST.MF")
    }
}

tasks.register("packageShellExecutable") {
    group = "distribution"
    description = "Gera um único arquivo .sh executável autocontido para Linux/macOS (requer Java 25+)."
    dependsOn(uberJar)
    val outFile = layout.buildDirectory.file("executable/rootl-${project.version}.sh")
    inputs.file(uberJar.flatMap { it.archiveFile })
    outputs.file(outFile)
    doLast {
        val jarFile = uberJar.get().archiveFile.get().asFile
        val target = outFile.get().asFile
        target.parentFile.mkdirs()
        target.outputStream().use { out ->
            out.write("#!/bin/sh\nexec java --enable-native-access=ALL-UNNAMED -jar \"$0\" \"$@\"\n".toByteArray(Charsets.UTF_8))
            jarFile.inputStream().use { it.copyTo(out) }
        }
        target.setExecutable(true, false)
    }
}

tasks.register<Exec>("packageNativeApp") {
    group = "distribution"
    description = "Gera uma imagem nativa com jpackage (executável 'rootl' no Linux/macOS ou 'rootl.exe' no Windows, sem exigir Java no destino)."
    dependsOn("installDist")
    val installLibDir = layout.buildDirectory.dir("install/rootl/lib")
    val destDir = layout.buildDirectory.dir("native")
    val mainJarName = "rootl-cli-${project.version}.jar"
    doFirst {
        destDir.get().asFile.resolve("rootl").deleteRecursively()
        destDir.get().asFile.mkdirs()
    }
    commandLine(
        "jpackage",
        "--type", "app-image",
        "--name", "rootl",
        "--app-version", project.version.toString(),
        "--input", installLibDir.get().asFile.absolutePath,
        "--main-jar", mainJarName,
        "--main-class", "io.rootl.cli.RootlArkCli",
        "--java-options", "--enable-native-access=ALL-UNNAMED",
        "--dest", destDir.get().asFile.absolutePath
    )
}
