package io.rootl.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.application.usecases.RootlVaultService;
import java.io.BufferedReader;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RootlTuiTest {
    @TempDir
    Path tempDir;

    @Test
    void executesFullInteractiveWorkflowViaGuidedMenu() throws Exception {
        Path vault = tempDir.resolve("interativo.rootl");
        Path sourceFile = tempDir.resolve("nota.txt");
        Files.writeString(sourceFile, "Documento criado para testar a TUI do RootL Ark.", StandardCharsets.UTF_8);

        Path singleExtract = tempDir.resolve("nota-extraida.txt");
        Path extractAllDir = tempDir.resolve("tudo");

        String script = String.join("\n",
                // 2) Criar novo cofre
                "2",
                vault.toString(),
                "tui-secret-1",
                "tui-secret-1",
                // 5) Adicionar arquivo
                "5",
                sourceFile.toString(),
                tempDir.toString(),
                "1",
                "n",
                "tui-secret-1",
                // 3) Listar objetos
                "3",
                "tui-secret-1",
                // 4) Info autenticada
                "4",
                "1",
                "tui-secret-1",
                // 9) Verificar integridade (completa)
                "9",
                "1",
                "tui-secret-1",
                // 6) Extrair objeto único por índice
                "6",
                "tui-secret-1",
                "1",
                singleExtract.toString(),
                // 7) Extrair todos
                "7",
                extractAllDir.toString(),
                "tui-secret-1",
                // 10) Trocar senha
                "10",
                "tui-secret-1",
                "tui-secret-2",
                "tui-secret-2",
                // 1) Testar senha antiga -> deve falhar graciosamente sem sair do menu
                "1",
                vault.toString(),
                "tui-secret-1",
                // 8) Remover objeto com senha nova
                "8",
                "nota.txt",
                "s",
                "tui-secret-2",
                // 0) Sair
                "0"
        ) + "\n";

        StringWriter outBuf = new StringWriter();
        TerminalIo io = TerminalIo.of(new BufferedReader(new StringReader(script)), new PrintWriter(outBuf));
        int exitCode = new RootlTui(new RootlVaultService(), io).run(null);

        assertEquals(0, exitCode);
        String output = outBuf.toString();
        assertTrue(output.contains("Cofre criado com sucesso"), output);
        assertTrue(output.contains("adicionados=1"), output);
        assertTrue(output.contains("nota.txt"), output);
        assertTrue(output.contains("OK: 1 objeto(s) verificados"), output);
        assertTrue(output.contains("Senha-mestra atualizada com sucesso"), output);
        assertTrue(output.contains("Erro:"), output);
        assertTrue(output.contains("Removidos 1 objeto(s)"), output);
        assertTrue(output.contains("Encerrando RootL Ark."), output);

        assertEquals("Documento criado para testar a TUI do RootL Ark.",
                Files.readString(singleExtract, StandardCharsets.UTF_8));
        assertEquals("Documento criado para testar a TUI do RootL Ark.",
                Files.readString(extractAllDir.resolve("nota.txt"), StandardCharsets.UTF_8));
    }
}
