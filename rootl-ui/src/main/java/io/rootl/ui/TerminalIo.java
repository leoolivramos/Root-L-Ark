package io.rootl.ui;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Abstração simples de entrada e saída de terminal para a TUI, usando leitura mascarada
 * via {@link Console} em sessões interativas e permitindo fluxos simulados em testes.
 */
public final class TerminalIo {
    private final BufferedReader reader;
    private final PrintWriter writer;
    private final Console console;

    private TerminalIo(BufferedReader reader, PrintWriter writer, Console console) {
        this.reader = Objects.requireNonNull(reader, "reader must not be null");
        this.writer = Objects.requireNonNull(writer, "writer must not be null");
        this.console = console;
    }

    public static TerminalIo system() {
        Console sysConsole = System.console();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintWriter out = new PrintWriter(System.out, true, StandardCharsets.UTF_8);
        return new TerminalIo(in, out, sysConsole);
    }

    public static TerminalIo of(BufferedReader reader, PrintWriter writer) {
        return new TerminalIo(reader, writer, null);
    }

    public void println() {
        writer.println();
        writer.flush();
    }

    public void println(String text) {
        writer.println(text);
        writer.flush();
    }

    public void printf(String format, Object... args) {
        writer.printf(format, args);
        writer.flush();
    }

    public String readLine(String prompt) throws IOException {
        writer.print(prompt);
        writer.flush();
        String line = reader.readLine();
        return line == null ? null : line.trim();
    }

    public char[] readPassword(String prompt, boolean confirm) throws IOException {
        char[] first = readSecretLine(prompt);
        if (first == null || first.length == 0) {
            throw new IllegalArgumentException("A senha-mestra não pode ser vazia.");
        }
        if (!confirm) {
            return first;
        }
        char[] second = readSecretLine("Confirme a senha");
        try {
            if (second == null || !Arrays.equals(first, second)) {
                Arrays.fill(first, '\0');
                throw new IllegalArgumentException("As senhas informadas não conferem.");
            }
            return first;
        } finally {
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }

    private char[] readSecretLine(String prompt) throws IOException {
        if (console != null) {
            return console.readPassword("%s: ", prompt);
        }
        writer.printf("%s: ", prompt);
        writer.flush();
        String line = reader.readLine();
        if (line == null) {
            return null;
        }
        return line.toCharArray();
    }
}
