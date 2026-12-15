package io.rootl.ui;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.ContainerInfo;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.info.ApplicationMetadata;
import io.rootl.application.usecases.AddObjectsUseCase;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.exceptions.RootlException;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectMetadata;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Interface interativa guiada no terminal (TUI) para executar as operações do RootL Ark
 * sobre contêineres `.rootl` sem necessidade de memorizar subcomandos ou flags.
 */
public final class RootlTui {
    private static final HexFormat HEX = HexFormat.of();

    private final RootlVaultService vaultService;
    private final TerminalIo io;
    private Path activeVault;

    public RootlTui() {
        this(new RootlVaultService(), TerminalIo.system());
    }

    public RootlTui(RootlVaultService vaultService, TerminalIo io) {
        this.vaultService = Objects.requireNonNull(vaultService, "vaultService must not be null");
        this.io = Objects.requireNonNull(io, "io must not be null");
    }

    /** Inicia o loop interativo do menu principal, opcionalmente com um cofre pré-selecionado. */
    public int run(Path initialVault) {
        if (initialVault != null) {
            this.activeVault = initialVault.toAbsolutePath().normalize();
        }

        while (true) {
            printMenu();
            String choice;
            try {
                choice = io.readLine("Escolha uma opção: ");
            } catch (IOException ex) {
                io.printf("Erro de leitura no terminal: %s%n", ex.getMessage());
                return 1;
            }

            if (choice == null || "0".equals(choice)) {
                io.println("Encerrando RootL Ark.");
                return 0;
            }

            try {
                dispatch(choice);
            } catch (RootlException | IOException | IllegalArgumentException | IllegalStateException ex) {
                io.printf("Erro: %s%n", ex.getMessage());
            }
        }
    }

    private void dispatch(String choice) throws IOException {
        switch (choice) {
            case "1" -> handleOpenVault();
            case "2" -> handleCreateVault();
            case "3" -> handleListObjects();
            case "4" -> handleInspectVault();
            case "5" -> handleAddObjects();
            case "6" -> handleExtractSingle();
            case "7" -> handleExtractAll();
            case "8" -> handleRemoveObjects();
            case "9" -> handleVerifyVault();
            case "10" -> handleChangePassword();
            default -> io.println("Opção inválida. Informe um número de 0 a 10.");
        }
    }

    private void printMenu() {
        io.println();
        io.println("==================================================");
        io.printf("  %s %s — Interface Interativa (.rootl)%n",
                ApplicationMetadata.PRODUCT_NAME, ApplicationMetadata.FORMAT_VERSION);
        io.println("==================================================");
        io.printf("  Cofre ativo: %s%n",
                activeVault != null ? activeVault : "(nenhum selecionado)");
        io.println("--------------------------------------------------");
        io.println("   1) Selecionar / Abrir cofre existente");
        io.println("   2) Criar novo cofre (.rootl)");
        io.println("   3) Listar objetos do cofre");
        io.println("   4) Ver informações do cofre (info)");
        io.println("   5) Adicionar arquivos ou diretórios");
        io.println("   6) Extrair um objeto específico");
        io.println("   7) Extrair todos os objetos");
        io.println("   8) Remover objetos do cofre");
        io.println("   9) Verificar integridade (verify)");
        io.println("  10) Alterar senha-mestra");
        io.println("   0) Sair");
        io.println("==================================================");
    }

    private void handleOpenVault() throws IOException {
        Path vault = promptVaultPath(true);
        if (vault == null) {
            return;
        }
        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            ContainerInfo info = vaultService.open(vault, password);
            this.activeVault = vault;
            io.printf("Cofre aberto: %s (ID: %s, %d objeto(s))%n",
                    vault, info.containerId().value(), info.authenticatedSummary().objectCount());
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleCreateVault() throws IOException {
        Path vault = promptVaultPath(true);
        if (vault == null) {
            return;
        }
        boolean overwrite = false;
        if (Files.exists(vault)) {
            overwrite = askYesNo("O arquivo já existe. Deseja sobrescrever? (s/N): ", false);
            if (!overwrite) {
                io.println("Criação cancelada.");
                return;
            }
        }
        char[] password = null;
        try {
            password = io.readPassword("Nova senha-mestra", true);
            ContainerCreationOptions defaults = ContainerCreationOptions.defaults();
            ContainerCreationOptions options = new ContainerCreationOptions(
                    defaults.kdfMemoryKiB(),
                    defaults.kdfIterations(),
                    defaults.kdfParallelism(),
                    defaults.chunkSizeBytes(),
                    overwrite
            );
            ContainerId id = vaultService.create(vault, password, options);
            this.activeVault = vault;
            io.printf("Cofre criado com sucesso: %s (ID: %s)%n", vault, id.value());
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleListObjects() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            List<ObjectMetadata> entries = vaultService.list(vault, password);
            if (entries.isEmpty()) {
                io.println("(cofre vazio)");
                return;
            }
            io.printf("%-4s %-12s %-12s %-6s %-6s %s%n",
                    "#", "ORIGINAL", "ARMAZENADO", "COMP", "CHUNKS", "CAMINHO");
            for (int i = 0; i < entries.size(); i++) {
                ObjectMetadata e = entries.get(i);
                io.printf("%-4d %-12d %-12d %-6s %-6d %s%n",
                        i + 1, e.originalSize(), e.storedSize(),
                        e.compression().name(), e.chunkCount(), e.relativePath());
            }
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleInspectVault() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        String mode = io.readLine("Modo [1=Autenticado (padrão), 2=Somente público]: ");
        ContainerInfo info;
        if ("2".equals(mode)) {
            info = vaultService.inspectPublic(vault);
        } else {
            char[] password = null;
            try {
                password = io.readPassword("Senha-mestra", false);
                info = vaultService.open(vault, password);
            } finally {
                ContainerCryptoSupport.wipe(password);
            }
        }
        io.printf("ID do Cofre    : %s%n", info.containerId().value());
        io.printf("Versão         : %d.%d%n", info.formatMajor(), info.formatMinor());
        io.printf("Argon2id       : memória=%d KiB, iterações=%d, paralelismo=%d%n",
                info.kdfMemoryKiB(), info.kdfIterations(), info.kdfParallelism());
        io.printf("Tamanho Chunk  : %d bytes%n", info.chunkSizeBytes());
        io.printf("Tamanho Arquivo: %d bytes%n", info.fileSizeBytes());
        io.printf("Objetos        : %d%n", info.footerObjectCount());
        if (info.authenticatedSummary() != null) {
            ContainerInfo.AuthenticatedSummary auth = info.authenticatedSummary();
            io.printf("Criado em      : %s%n", Instant.ofEpochMilli(auth.createdAtEpochMs()));
            io.printf("Atualizado em  : %s%n", Instant.ofEpochMilli(auth.updatedAtEpochMs()));
            io.printf("Total Original : %d bytes%n", auth.totalOriginalSizeBytes());
            io.printf("Total Armaz.   : %d bytes%n", auth.totalStoredSizeBytes());
            io.printf("Merkle Global  : %s%n", HEX.formatHex(auth.globalMerkleRoot()));
        }
    }

    private void handleAddObjects() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        String rawInputs = io.readLine("Arquivos ou diretórios (separe múltiplos por vírgula): ");
        if (rawInputs == null || rawInputs.isEmpty()) {
            io.println("Nenhum caminho informado.");
            return;
        }
        List<Path> inputs = new ArrayList<>();
        for (String part : rawInputs.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                inputs.add(Path.of(trimmed));
            }
        }
        String baseRaw = io.readLine("Diretório-base para caminhos relativos (Enter para padrão): ");
        Path baseDir = (baseRaw == null || baseRaw.isEmpty()) ? null : Path.of(baseRaw);

        String compChoice = io.readLine("Compressão [1=AUTO (padrão), 2=NONE, 3=ZSTD]: ");
        CompressionMode compression = switch (compChoice == null ? "" : compChoice) {
            case "2" -> CompressionMode.NONE;
            case "3" -> CompressionMode.ZSTD;
            default -> CompressionMode.AUTO;
        };
        boolean replace = askYesNo("Substituir objetos existentes com mesmo caminho? (s/N): ", false);

        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            AddObjectsUseCase.AddResult res = vaultService.add(
                    vault, password, inputs, new AddObjectsOptions(compression, replace, baseDir));
            io.printf("Concluído: adicionados=%d, substituídos=%d, total=%d%n",
                    res.addedCount(), res.replacedCount(), res.totalObjects());
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleExtractSingle() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            List<ObjectMetadata> entries = vaultService.list(vault, password);
            if (entries.isEmpty()) {
                io.println("O cofre está vazio.");
                return;
            }
            for (int i = 0; i < entries.size(); i++) {
                io.printf("  %d) %s (%d bytes)%n",
                        i + 1, entries.get(i).relativePath(), entries.get(i).originalSize());
            }
            String selection = io.readLine("Informe o número ou o caminho do objeto: ");
            if (selection == null || selection.isEmpty()) {
                return;
            }
            String targetObject = resolveSelection(selection, entries);
            String destRaw = io.readLine("Destino (arquivo ou pasta, Enter para pasta atual): ");
            Path dest = (destRaw == null || destRaw.isEmpty()) ? null : Path.of(destRaw);
            Path written = vaultService.extract(vault, password, targetObject, dest);
            io.printf("Extraído para: %s%n", written);
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleExtractAll() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        String destRaw = io.readLine("Diretório de destino (Enter para './extraido'): ");
        Path dest = Path.of((destRaw == null || destRaw.isEmpty()) ? "extraido" : destRaw);

        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            int count = vaultService.extractAll(vault, password, dest);
            io.printf("Extraídos %d objeto(s) para %s%n", count, dest.toAbsolutePath().normalize());
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleRemoveObjects() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        String rawPaths = io.readLine("Caminho(s) interno(s) para remover (separe por vírgula): ");
        if (rawPaths == null || rawPaths.isEmpty()) {
            return;
        }
        List<String> targets = new ArrayList<>();
        for (String part : rawPaths.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                targets.add(trimmed);
            }
        }
        if (targets.isEmpty() || !askYesNo("Confirmar remoção? (s/N): ", false)) {
            io.println("Remoção cancelada.");
            return;
        }

        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            int removed = vaultService.remove(vault, password, targets);
            io.printf("Removidos %d objeto(s) de %s%n", removed, vault);
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleVerifyVault() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        String mode = io.readLine("Verificação [1=Completa GCM+Merkle (padrão), 2=Rápida Merkle-only]: ");
        boolean fullCrypto = !"2".equals(mode);

        char[] password = null;
        try {
            password = io.readPassword("Senha-mestra", false);
            VerificationReport report = vaultService.verify(vault, password, fullCrypto);
            if (report.valid()) {
                io.printf("OK: %d objeto(s) verificados, globalMerkle=%s, layout=%s%n",
                        report.objectResults().size(), report.globalMerkleValid(), report.layoutValid());
                return;
            }
            io.printf("FALHA DE INTEGRIDADE (globalMerkle=%s, layout=%s)%n",
                    report.globalMerkleValid(), report.layoutValid());
            for (String err : report.layoutErrors()) {
                io.printf("  [LAYOUT] %s%n", err);
            }
            for (VerificationReport.ObjectResult obj : report.failedObjects()) {
                io.printf("  [OBJETO] %s (chunk=%s): %s%n",
                        obj.relativePath(), obj.failedChunkIndex(), obj.failureReason());
            }
        } finally {
            ContainerCryptoSupport.wipe(password);
        }
    }

    private void handleChangePassword() throws IOException {
        Path vault = ensureActiveVault();
        if (vault == null) {
            return;
        }
        char[] currentPw = null;
        char[] newPw = null;
        try {
            currentPw = io.readPassword("Senha-mestra atual", false);
            newPw = io.readPassword("Nova senha-mestra", true);
            vaultService.changePassword(vault, currentPw, newPw, PasswordChangeOptions.keepExisting());
            io.printf("Senha-mestra atualizada com sucesso em %s%n", vault);
        } finally {
            ContainerCryptoSupport.wipe(currentPw);
            ContainerCryptoSupport.wipe(newPw);
        }
    }

    private Path ensureActiveVault() throws IOException {
        if (activeVault != null) {
            return activeVault;
        }
        Path chosen = promptVaultPath(true);
        if (chosen != null) {
            this.activeVault = chosen;
        }
        return chosen;
    }

    private Path promptVaultPath(boolean allowBlankCancel) throws IOException {
        String raw = io.readLine("Caminho do arquivo .rootl: ");
        if (raw == null || raw.isEmpty()) {
            if (allowBlankCancel) {
                io.println("Operação cancelada.");
            }
            return null;
        }
        return Path.of(raw).toAbsolutePath().normalize();
    }

    private boolean askYesNo(String prompt, boolean defaultValue) throws IOException {
        String answer = io.readLine(prompt);
        if (answer == null || answer.isEmpty()) {
            return defaultValue;
        }
        return "s".equalsIgnoreCase(answer) || "sim".equalsIgnoreCase(answer) || "y".equalsIgnoreCase(answer);
    }

    private static String resolveSelection(String selection, List<ObjectMetadata> entries) {
        try {
            int idx = Integer.parseInt(selection);
            if (idx >= 1 && idx <= entries.size()) {
                return entries.get(idx - 1).relativePath();
            }
        } catch (NumberFormatException ignored) {
            // Trata como caminho literal informado pelo usuário
        }
        return selection;
    }
}
