package io.rootl.cli;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import picocli.CommandLine.Option;

/**
 * Opções reutilizáveis do Picocli para informar senhas-mestras de forma segura sem expô-las em argumentos posicionais.
 */
final class PasswordOptions {
    @Option(names = "--password-file", description = "Read master password from a UTF-8 file (first line)")
    Path passwordFile;

    @Option(names = "--password-env", description = "Read master password from the named environment variable")
    String passwordEnv;

    @Option(names = "--password-stdin", description = "Read master password from standard input")
    boolean passwordStdin;

    char[] resolvePassword(String prompt, boolean confirmInteractive) throws IOException {
        int sources = (passwordFile != null ? 1 : 0) + (passwordEnv != null ? 1 : 0) + (passwordStdin ? 1 : 0);
        if (sources > 1) {
            throw new IllegalArgumentException(
                    "Specify at most one of --password-file, --password-env, or --password-stdin");
        }
        if (passwordFile != null) {
            return readFirstLineFromFile(passwordFile);
        }
        if (passwordEnv != null) {
            return readFromEnv(passwordEnv);
        }
        if (passwordStdin) {
            return readLineFromStdin();
        }
        return readInteractive(prompt, confirmInteractive);
    }

    static char[] readFirstLineFromFile(Path file) throws IOException {
        String content = Files.readString(file, StandardCharsets.UTF_8);
        String firstLine = stripTrailingNewlines(content);
        if (firstLine.isEmpty()) {
            throw new IllegalArgumentException("Password file is empty: " + file);
        }
        return firstLine.toCharArray();
    }

    static char[] readFromEnv(String envName) {
        String value = System.getenv(envName);
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("Environment variable is unset or empty: " + envName);
        }
        return value.toCharArray();
    }

    static char[] readLineFromStdin() throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line = reader.readLine();
        if (line == null || line.isEmpty()) {
            throw new IllegalArgumentException("No password received on standard input");
        }
        return line.toCharArray();
    }

    static char[] readInteractive(String prompt, boolean confirm) {
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException(
                    "Interactive console unavailable; provide --password-file, --password-env, or --password-stdin");
        }
        char[] first = console.readPassword("%s: ", Objects.requireNonNull(prompt));
        if (first == null || first.length == 0) {
            throw new IllegalArgumentException("Master password must not be empty");
        }
        if (!confirm) {
            return first;
        }
        char[] second = console.readPassword("Confirm %s: ", prompt.toLowerCase());
        try {
            if (second == null || !Arrays.equals(first, second)) {
                Arrays.fill(first, '\0');
                throw new IllegalArgumentException("Passwords do not match");
            }
            return first;
        } finally {
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }

    private static String stripTrailingNewlines(String text) {
        int end = text.length();
        while (end > 0 && (text.charAt(end - 1) == '\n' || text.charAt(end - 1) == '\r')) {
            end--;
        }
        return text.substring(0, end);
    }
}
