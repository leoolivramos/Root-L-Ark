package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerInfo;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.application.usecases.AddObjectsUseCase.AddResult;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.cli.RootlArkCli;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.exceptions.ObjectAlreadyExistsException;
import io.rootl.core.exceptions.ObjectNotFoundException;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectMetadata;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class Phase5UseCasesAndCliTest {
    @TempDir
    Path tempDir;

    @Test
    void executesFullUseCaseLifecycleIncludingReplaceRemoveAndPasswordRotation() throws Exception {
        RootlVaultService service = new RootlVaultService();
        Path vault = tempDir.resolve("vault.rootl");
        char[] password = "initial-strong-password".toCharArray();

        ContainerCreationOptions fastCreate = new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB, 1, 1, ContainerLimits.MIN_CHUNK_SIZE_BYTES, false);
        ContainerId createdId = service.create(vault, password, fastCreate);
        assertNotNull(createdId);

        ContainerInfo publicInfo = service.inspectPublic(vault);
        assertEquals(createdId, publicInfo.containerId());
        assertEquals(0, publicInfo.footerObjectCount());
        assertNull(publicInfo.authenticatedSummary());

        // Prepare recursive folder + standalone file
        Path corpus = tempDir.resolve("corpus");
        Path docsDir = corpus.resolve("docs");
        Files.createDirectories(docsDir);
        Path contract = docsDir.resolve("contrato.txt");
        Files.writeString(contract, "Contrato sigiloso v1\n".repeat(400), StandardCharsets.UTF_8);

        Path photo = docsDir.resolve("foto.jpg");
        byte[] photoBytes = new byte[80 * 1024];
        new Random(7L).nextBytes(photoBytes);
        Files.write(photo, photoBytes);

        AddResult addResult = service.add(vault, password, List.of(docsDir), AddObjectsOptions.defaults());
        assertEquals(2, addResult.addedCount());
        assertEquals(0, addResult.replacedCount());
        assertEquals(2, addResult.totalObjects());

        List<ObjectMetadata> listed = service.list(vault, password);
        assertEquals(List.of("docs/contrato.txt", "docs/foto.jpg"),
                listed.stream().map(ObjectMetadata::relativePath).toList());

        // Duplicate without --replace must fail
        assertThrows(ObjectAlreadyExistsException.class,
                () -> service.add(vault, password, List.of(docsDir), AddObjectsOptions.defaults()));

        // Update contrato.txt with --replace
        Files.writeString(contract, "Contrato sigiloso v2 atualizado\n".repeat(350), StandardCharsets.UTF_8);
        AddResult replaceResult = service.add(vault, password, List.of(docsDir),
                new AddObjectsOptions(CompressionMode.AUTO, true, corpus));
        assertEquals(0, replaceResult.addedCount());
        assertEquals(2, replaceResult.replacedCount());
        assertEquals(2, replaceResult.totalObjects());

        // Extract single file & extract-all
        Path singleOut = tempDir.resolve("single/contrato-extraido.txt");
        service.extract(vault, password, "docs/contrato.txt", singleOut);
        assertEquals(Files.readString(contract, StandardCharsets.UTF_8),
                Files.readString(singleOut, StandardCharsets.UTF_8));

        Path allOut = tempDir.resolve("extracted-all");
        assertEquals(2, service.extractAll(vault, password, allOut));
        assertArrayEquals(photoBytes, Files.readAllBytes(allOut.resolve("docs/foto.jpg")));

        // Remove one object
        assertEquals(1, service.remove(vault, password, List.of("docs/foto.jpg")));
        assertEquals(List.of("docs/contrato.txt"),
                service.list(vault, password).stream().map(ObjectMetadata::relativePath).toList());
        assertThrows(ObjectNotFoundException.class,
                () -> service.extract(vault, password, "docs/foto.jpg", tempDir.resolve("missing.jpg")));

        // Rotate master password
        char[] newPassword = "rotated-master-password!".toCharArray();
        service.changePassword(vault, password, newPassword, PasswordChangeOptions.keepExisting());

        assertThrows(AuthenticationFailedException.class, () -> service.open(vault, password));
        ContainerInfo reopened = service.open(vault, newPassword);
        assertEquals(createdId, reopened.containerId());
        assertEquals(1, reopened.authenticatedSummary().objectCount());
        assertTrue(service.verify(vault, newPassword, true).valid());

        Path afterPwChangeOut = tempDir.resolve("after-pw-change.txt");
        service.extract(vault, newPassword, "docs/contrato.txt", afterPwChangeOut);
        assertEquals(Files.readString(contract, StandardCharsets.UTF_8),
                Files.readString(afterPwChangeOut, StandardCharsets.UTF_8));
    }

    @Test
    void executesAllCliCommandsWithExitCodes() throws Exception {
        Path vault = tempDir.resolve("cli-vault.rootl");
        Path pwFile = tempDir.resolve("pw.txt");
        Path newPwFile = tempDir.resolve("new-pw.txt");
        Files.writeString(pwFile, "cli-secret-123\n", StandardCharsets.UTF_8);
        Files.writeString(newPwFile, "cli-secret-456\n", StandardCharsets.UTF_8);

        Path inputFile = tempDir.resolve("hello.txt");
        Files.writeString(inputFile, "Olá RootL Ark via CLI!", StandardCharsets.UTF_8);

        assertEquals(0, runCli(
                "create", vault.toString(),
                "--memory-kib", String.valueOf(ContainerLimits.MIN_KDF_MEMORY_KIB),
                "--iterations", "1",
                "--parallelism", "1",
                "--chunk-size", String.valueOf(ContainerLimits.MIN_CHUNK_SIZE_BYTES),
                "--password-file", pwFile.toString()
        ).exitCode());

        assertEquals(0, runCli(
                "add", vault.toString(), inputFile.toString(),
                "--password-file", pwFile.toString()
        ).exitCode());

        CliResult listRes = runCli("list", vault.toString(), "--password-file", pwFile.toString());
        assertEquals(0, listRes.exitCode());
        assertTrue(listRes.stdout().contains("hello.txt"));

        CliResult infoPublic = runCli("info", vault.toString(), "--public-only");
        assertEquals(0, infoPublic.exitCode());
        assertTrue(infoPublic.stdout().contains("Object Count   : 1 (footer)"));

        assertEquals(0, runCli("open", vault.toString(), "--password-file", pwFile.toString()).exitCode());
        assertEquals(0, runCli("verify", vault.toString(), "--password-file", pwFile.toString()).exitCode());

        Path extractDir = tempDir.resolve("cli-extract");
        assertEquals(0, runCli(
                "extract-all", vault.toString(), extractDir.toString(),
                "--password-file", pwFile.toString()
        ).exitCode());
        assertEquals("Olá RootL Ark via CLI!", Files.readString(extractDir.resolve("hello.txt"), StandardCharsets.UTF_8));

        // Wrong password returns security exit code 3
        Path wrongPwFile = tempDir.resolve("wrong.txt");
        Files.writeString(wrongPwFile, "wrong-pass", StandardCharsets.UTF_8);
        assertEquals(3, runCli("verify", vault.toString(), "--password-file", wrongPwFile.toString()).exitCode());

        // Change password via CLI
        assertEquals(0, runCli(
                "password", "change", vault.toString(),
                "--password-file", pwFile.toString(),
                "--new-password-file", newPwFile.toString()
        ).exitCode());

        assertEquals(3, runCli("open", vault.toString(), "--password-file", pwFile.toString()).exitCode());
        assertEquals(0, runCli("verify", vault.toString(), "--password-file", newPwFile.toString()).exitCode());

        // Remove via CLI
        assertEquals(0, runCli(
                "remove", vault.toString(), "hello.txt",
                "--password-file", newPwFile.toString()
        ).exitCode());
        CliResult emptyList = runCli("list", vault.toString(), "--password-file", newPwFile.toString());
        assertEquals(0, emptyList.exitCode());
        assertTrue(emptyList.stdout().contains("(empty container)"));
    }

    private record CliResult(int exitCode, String stdout, String stderr) {
    }

    private static CliResult runCli(String... args) {
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        CommandLine cmd = new CommandLine(new RootlArkCli())
                .setOut(new PrintWriter(outBuf))
                .setErr(new PrintWriter(errBuf));
        int code = cmd.execute(args);
        return new CliResult(code, outBuf.toString(), errBuf.toString());
    }
}
